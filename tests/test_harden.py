import ctypes
import errno
import io
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from keepassbro import cli, harden
from tests.make_fake_db import make


_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_FAKE_PIN = b"Fake-PIN-7391"


class _ExitRequested(Exception):
    def __init__(self, code):
        self.code = code


class HardenProcessTests(unittest.TestCase):
    def test_missing_process_control_library_is_reported(self):
        with patch(
            "keepassbro.harden.ctypes.CDLL",
            side_effect=OSError("libc is unavailable"),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "cannot load process control library"
            ):
                harden.harden_process()

    def test_missing_prctl_is_reported(self):
        with patch("keepassbro.harden.ctypes.CDLL", return_value=object()):
            with self.assertRaisesRegex(
                RuntimeError, "cannot disable process dumps: prctl is unavailable"
            ):
                harden.harden_process()

    def test_prctl_failure_stops_before_core_limit_change(self):
        libc = type("Libc", (), {})()
        libc.prctl = Mock(return_value=-1)
        setrlimit = Mock()

        with (
            patch("keepassbro.harden.ctypes.CDLL", return_value=libc),
            patch("keepassbro.harden.ctypes.get_errno", return_value=errno.EPERM),
            patch("keepassbro.harden.resource.setrlimit", setrlimit),
        ):
            with self.assertRaisesRegex(RuntimeError, "cannot disable process dumps"):
                harden.harden_process()

        libc.prctl.assert_called_once_with(harden._PR_SET_DUMPABLE, 0, 0, 0, 0)
        setrlimit.assert_not_called()

    def test_core_limit_failure_is_reported_after_prctl(self):
        libc = type("Libc", (), {})()
        libc.prctl = Mock(return_value=0)

        with (
            patch("keepassbro.harden.ctypes.CDLL", return_value=libc),
            patch(
                "keepassbro.harden.resource.setrlimit",
                side_effect=OSError(errno.EPERM, "blocked"),
            ) as setrlimit,
        ):
            with self.assertRaisesRegex(RuntimeError, "cannot disable core dumps"):
                harden.harden_process()

        libc.prctl.assert_called_once_with(harden._PR_SET_DUMPABLE, 0, 0, 0, 0)
        setrlimit.assert_called_once_with(harden.resource.RLIMIT_CORE, (0, 0))

    def test_parent_death_signal_uses_prctl(self):
        libc = type("Libc", (), {})()
        libc.prctl = Mock(return_value=0)

        with patch("keepassbro.harden.ctypes.CDLL", return_value=libc):
            harden.set_parent_death_signal(signal.SIGTERM)

        libc.prctl.assert_called_once_with(
            harden._PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0
        )

    def test_parent_death_signal_failure_is_reported(self):
        libc = type("Libc", (), {})()
        libc.prctl = Mock(return_value=-1)

        with (
            patch("keepassbro.harden.ctypes.CDLL", return_value=libc),
            patch("keepassbro.harden.ctypes.get_errno", return_value=errno.EPERM),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "cannot set parent-death signal"
            ):
                harden.set_parent_death_signal(signal.SIGTERM)

        libc.prctl.assert_called_once_with(
            harden._PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0
        )

    def test_cli_reports_hardening_failure_before_database_or_password(self):
        with (
            patch(
                "keepassbro.harden.harden_process",
                side_effect=RuntimeError("process protection failed"),
            ) as protect,
            patch("keepassbro.cli.getpass") as getpass,
            patch("keepassbro.broker.serve") as serve,
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
        ):
            result = cli.main(["agent", "--db", "/missing/test.kdbx"])

        self.assertEqual(result, 2)
        protect.assert_called_once_with()
        getpass.assert_not_called()
        serve.assert_not_called()
        self.assertIn("process protection failed", stderr.getvalue())
        self.assertNotIn("database not found", stderr.getvalue())

    def test_streams_are_flushed_before_fork(self):
        events = []

        class FlushProbe(io.StringIO):
            def __init__(self, name):
                super().__init__()
                self.name = name

            def flush(self):
                events.append(f"{self.name}.flush")
                super().flush()

        with (
            patch("keepassbro.harden.harden_process"),
            patch(
                "keepassbro.cli.os.fork",
                side_effect=lambda: events.append("fork") or 4321,
            ),
            patch("keepassbro.cli.os.waitpid", return_value=(4321, 2 << 8)),
            patch("signal.signal", return_value=signal.SIG_DFL),
            patch("sys.stdout", FlushProbe("stdout")),
            patch("sys.stderr", FlushProbe("stderr")),
        ):
            result = cli._run_agent("unused/test.kdbx")

        self.assertEqual(result, 2)
        self.assertEqual(events[:3], ["stdout.flush", "stderr.flush", "fork"])

    def test_fork_child_exit_codes_and_error_output(self):
        handlers = {}

        def invoke_child(child, death_signal_error=None, parent_exited=False):
            def fake_exit(code):
                raise _ExitRequested(code)

            def fake_signal(signum, handler):
                handlers[signum] = handler
                return signal.SIG_DFL

            with (
                patch("keepassbro.harden.harden_process"),
                patch("keepassbro.cli.os.fork", return_value=0),
                patch(
                    "keepassbro.harden.set_parent_death_signal",
                    side_effect=death_signal_error,
                ),
                patch(
                    "keepassbro.cli.os.getppid",
                    return_value=os.getpid() + int(parent_exited),
                ),
                patch("keepassbro.cli.os._exit", side_effect=fake_exit),
                patch("signal.signal", side_effect=fake_signal),
                patch.object(cli, "_agent_child", side_effect=child),
                patch("sys.stdout", new_callable=io.StringIO),
                patch("sys.stderr", new_callable=io.StringIO) as stderr,
            ):
                with self.assertRaises(_ExitRequested) as requested:
                    cli._run_agent("unused/test.kdbx")
            return requested.exception.code, stderr.getvalue()

        def returns(_database_path, _scrub):
            return None

        def interrupts(_database_path, _scrub):
            raise KeyboardInterrupt

        def fails(_database_path, _scrub):
            raise BaseException("child failure")

        def receives_term(_database_path, _scrub):
            handlers[signal.SIGTERM](signal.SIGTERM, None)

        self.assertEqual(invoke_child(returns)[0], 0)
        self.assertEqual(invoke_child(interrupts)[0], 0)
        error_code, error_output = invoke_child(fails)
        self.assertEqual(error_code, 2)
        self.assertIn("child failure", error_output)
        self.assertEqual(invoke_child(receives_term)[0], 128 + signal.SIGTERM)
        protection_code, protection_output = invoke_child(
            returns, RuntimeError("cannot set parent-death signal")
        )
        self.assertEqual(protection_code, 2)
        self.assertIn("cannot set parent-death signal", protection_output)
        self.assertEqual(invoke_child(returns, parent_exited=True)[0], 2)

    def test_real_fork_child_never_returns_to_calling_process(self):
        source = (
            "import os, sys\n"
            "from keepassbro import cli\n"
            "marker, mode = sys.argv[1:]\n"
            "def child(_database_path, _scrub):\n"
            "    with open(marker, 'a', encoding='ascii') as output:\n"
            "        output.write('child:' + str(os.getpid()) + '\\n')\n"
            "    if mode == 'error':\n"
            "        raise RuntimeError('expected child error')\n"
            "cli._agent_child = child\n"
            "result = cli.main(['agent', '--db', 'unused/test.kdbx'])\n"
            "children_path = '/proc/self/task/' + str(os.getpid()) + '/children'\n"
            "children = open(children_path, encoding='ascii').read()\n"
            "if children.strip():\n"
            "    raise AssertionError('a child process remained after cli.main')\n"
            "with open(marker, 'a', encoding='ascii') as output:\n"
            "    output.write('parent:' + str(result) + '\\n')\n"
            "sys.exit(result)\n"
        )

        for mode, expected_code in (("return", 0), ("error", 2)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "fork-events.txt"
                process = subprocess.run(
                    [sys.executable, "-c", source, os.fspath(marker), mode],
                    cwd=_PROJECT_ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=10,
                )

                self.assertEqual(
                    process.returncode,
                    expected_code,
                    process.stderr.decode("utf-8", errors="replace"),
                )
                lines = marker.read_text(encoding="ascii").splitlines()
                self.assertEqual(len(lines), 2)
                self.assertTrue(lines[0].startswith("child:"))
                self.assertEqual(lines[1], f"parent:{expected_code}")
                if mode == "error":
                    self.assertIn(
                        "expected child error",
                        process.stderr.decode("utf-8", errors="replace"),
                    )

    @unittest.skipIf(os.geteuid() == 0, "root can bypass procfs ptrace checks")
    def test_hardened_process_blocks_proc_access_and_control_does_not(self):
        control, address = self._start_waiting_process(False)
        protected = None
        try:
            self._assert_proc_access(control.pid, address, protected=False)
        finally:
            self._stop_waiting_process(control)

        protected, address = self._start_waiting_process(True)
        try:
            self._assert_proc_access(protected.pid, address, protected=True)
        finally:
            self._stop_waiting_process(protected)

    @unittest.skipIf(os.geteuid() == 0, "root can bypass procfs ptrace checks")
    def test_mem_descriptor_open_before_hardening_cannot_read_after_fork(self):
        marker = b"FAKE-forked-value-54321"
        for fork_child in (False, True):
            process = self._start_before_hardening(fork_child)
            mem_fd = os.open(f"/proc/{process.pid}/mem", os.O_RDONLY)
            maps_fd = os.open(f"/proc/{process.pid}/maps", os.O_RDONLY)
            try:
                process.stdin.write(b"\n")
                process.stdin.flush()
                fields = process.stdout.readline().split()
                self.assertEqual(len(fields), 2)
                target_pid, address = map(int, fields)
                if fork_child:
                    self.assertNotEqual(target_pid, process.pid)
                else:
                    self.assertEqual(target_pid, process.pid)

                try:
                    observed = os.pread(mem_fd, len(marker), address)
                except OSError as error:
                    self.assertIn(error.errno, (errno.EIO, errno.EFAULT))
                    observed = b""
                with self.subTest(fork_child=fork_child):
                    if fork_child:
                        self.assertNotEqual(observed, marker)
                    else:
                        self.assertEqual(observed, marker)

                self.assertTrue(os.read(maps_fd, 1))
                process.stdin.write(b"\n")
                process.stdin.flush()
                process.stdin.close()
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                os.close(mem_fd)
                os.close(maps_fd)
                if process.poll() is None:
                    process.kill()
                    process.wait()
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()

    def test_agent_child_refuses_nonzero_tracer(self):
        with patch(
            "builtins.open",
            return_value=io.StringIO("Name:\tpython3\nTracerPid:\t123\n"),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "^a debugger is attached to the broker - not started$",
            ):
                cli._agent_child("/unused/test.kdbx")

    def _assert_proc_access(self, pid, address, protected):
        for entry in ("mem", "environ", "maps"):
            with self.subTest(protected=protected, entry=entry):
                if protected:
                    with self.assertRaises(PermissionError) as raised:
                        open(f"/proc/{pid}/{entry}", "rb")
                    self.assertEqual(raised.exception.errno, errno.EACCES)
                else:
                    with open(f"/proc/{pid}/{entry}", "rb") as stream:
                        if entry == "mem":
                            self.assertEqual(
                                os.pread(stream.fileno(), 21, address),
                                b"FAKE-review-value-777",
                            )

        for entry, operation in (
            ("fd/", lambda: os.listdir(f"/proc/{pid}/fd")),
            ("cwd", lambda: os.readlink(f"/proc/{pid}/cwd")),
            ("root", lambda: os.readlink(f"/proc/{pid}/root")),
        ):
            with self.subTest(protected=protected, entry=entry):
                if protected:
                    with self.assertRaises(PermissionError) as raised:
                        operation()
                    self.assertEqual(raised.exception.errno, errno.EACCES)
                else:
                    self.assertTrue(operation())
        with self.subTest(protected=protected, entry="fd/3"):
            if protected:
                with self.assertRaises(PermissionError) as raised:
                    os.readlink(f"/proc/{pid}/fd/3")
                self.assertEqual(raised.exception.errno, errno.EACCES)
            else:
                self.assertTrue(os.readlink(f"/proc/{pid}/fd/3"))

        libc = ctypes.CDLL(None, use_errno=True)
        libc.process_vm_readv.restype = ctypes.c_ssize_t
        libc.process_vm_readv.argtypes = (
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
        )

        class IOVec(ctypes.Structure):
            _fields_ = (("base", ctypes.c_void_p), ("length", ctypes.c_size_t))

        marker = b"FAKE-review-value-777"
        local_buffer = ctypes.create_string_buffer(len(marker))
        local = IOVec(ctypes.cast(local_buffer, ctypes.c_void_p), len(marker))
        remote = IOVec(ctypes.c_void_p(address), len(marker))
        ctypes.set_errno(0)
        copied = libc.process_vm_readv(
            pid,
            ctypes.byref(local),
            1,
            ctypes.byref(remote),
            1,
            0,
        )
        with self.subTest(protected=protected, entry="process_vm_readv"):
            if protected:
                self.assertEqual(copied, -1)
                self.assertEqual(ctypes.get_errno(), errno.EPERM)
            else:
                self.assertEqual(copied, len(marker))
                self.assertEqual(local_buffer.raw, marker)

        libc.ptrace.restype = ctypes.c_long
        libc.ptrace.argtypes = (
            ctypes.c_long,
            ctypes.c_long,
            ctypes.c_void_p,
            ctypes.c_void_p,
        )
        ctypes.set_errno(0)
        attached = libc.ptrace(16, pid, None, None)  # PTRACE_ATTACH
        with self.subTest(protected=protected, entry="PTRACE_ATTACH"):
            if protected:
                self.assertEqual(attached, -1)
                self.assertIn(ctypes.get_errno(), (errno.EPERM, errno.EACCES))
            else:
                self.assertEqual(attached, 0)
                try:
                    waited, status = os.waitpid(pid, os.WUNTRACED)
                    self.assertEqual(waited, pid)
                    self.assertTrue(os.WIFSTOPPED(status))
                finally:
                    self.assertEqual(libc.ptrace(17, pid, None, None), 0)

    def _start_waiting_process(self, protect):
        source = (
            "import ctypes, sys\n"
            "if sys.argv[1] == 'yes':\n"
            "    from keepassbro.harden import harden_process\n"
            "    harden_process()\n"
            "value = ctypes.create_string_buffer(b'FAKE-review-value-777')\n"
            "host_file = open('/etc/hostname', 'rb')\n"
            "print(ctypes.addressof(value), flush=True)\n"
            "sys.stdin.buffer.readline()\n"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", source, "yes" if protect else "no"],
            cwd=_PROJECT_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            readable, _, _ = select.select([process.stdout], [], [], 5)
            self.assertTrue(readable, "child did not report ready")
            address = int(process.stdout.readline())
        except BaseException:
            process.kill()
            process.communicate()
            raise
        return process, address

    def _start_before_hardening(self, fork_child):
        source = (
            "import ctypes, os, sys\n"
            "from keepassbro.harden import harden_process\n"
            "print('ready', flush=True)\n"
            "sys.stdin.buffer.readline()\n"
            "harden_process()\n"
            "if sys.argv[1] == 'yes':\n"
            "    child = os.fork()\n"
            "    if child:\n"
            "        os.waitpid(child, 0)\n"
            "        os._exit(0)\n"
            "value = ctypes.create_string_buffer(b'FAKE-forked-value-54321')\n"
            "print(os.getpid(), ctypes.addressof(value), flush=True)\n"
            "sys.stdin.buffer.readline()\n"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", source, "yes" if fork_child else "no"],
            cwd=_PROJECT_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            readable, _, _ = select.select([process.stdout], [], [], 5)
            self.assertTrue(readable, "child did not report its unprotected state")
            self.assertEqual(process.stdout.readline(), b"ready\n")
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
            raise
        return process

    @staticmethod
    def _stop_waiting_process(process):
        try:
            process.communicate(input=b"\n", timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()


class HardenedAgentTests(unittest.TestCase):
    def test_agent_hides_proc_and_exec_command_can_read_its_own_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            directory_path = Path(directory)
            database_path = directory_path / "fake.kdbx"
            make(database_path, "fake-password")

            socket_path = directory_path / "agent.sock"
            log_path = directory_path / "agent.log"
            owner_output = directory_path / "owner.log"
            environment = dict(os.environ)
            environment.update(
                {
                    "NO_COLOR": "1",
                    "KEEPASSBRO_SOCK": os.fspath(socket_path),
                    "KEEPASSBRO_LOG": os.fspath(log_path),
                    "TERM": "dumb",
                }
            )

            with owner_output.open("wb") as owner_stream:
                agent = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "keepassbro",
                        "agent",
                        "--db",
                        os.fspath(database_path),
                    ],
                    cwd=_PROJECT_ROOT,
                    env=environment,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=owner_stream,
                    start_new_session=True,
                )
                client = None
                try:
                    self._unlock(agent, owner_output)
                    self._wait_until(
                        socket_path.exists,
                        agent,
                        "agent did not start",
                    )
                    if os.geteuid() != 0:
                        for entry in ("mem", "environ", "maps"):
                            with self.subTest(entry=entry):
                                with self.assertRaises(PermissionError) as raised:
                                    open(f"/proc/{agent.pid}/{entry}", "rb")
                                self.assertEqual(raised.exception.errno, errno.EACCES)

                    source = (
                        "import os, resource\n"
                        "from pathlib import Path\n"
                        "data = Path('/proc/self/environ').read_bytes()\n"
                        "assert b'PATH=' in data\n"
                        "assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)\n"
                        "if os.geteuid() != 0:\n"
                        "    try:\n"
                        "        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))\n"
                        "    except (OSError, ValueError):\n"
                        "        pass\n"
                        "    else:\n"
                        "        raise AssertionError('non-root raised RLIMIT_CORE')\n"
                        "print('child-environ-readable')\n"
                    )
                    client = subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "keepassbro",
                            "run",
                            "--why",
                            "check child process access",
                            "-e",
                            "TOKEN=porkbun/api-key/password",
                            "--timeout",
                            "5",
                            "--",
                            "python3",
                            "-c",
                            source,
                        ],
                        cwd=_PROJECT_ROOT,
                        env=environment,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                    self._wait_for_prompt(agent, owner_output)
                    time.sleep(0.05)
                    agent.stdin.write(b"y" + _FAKE_PIN + b"\n")
                    agent.stdin.flush()
                    stdout, stderr = client.communicate(timeout=10)

                    self.assertEqual(client.returncode, 0, stderr.decode("utf-8", errors="replace"))
                    self.assertEqual(stdout, b"child-environ-readable\n")
                finally:
                    if client is not None and client.poll() is None:
                        client.kill()
                        client.communicate()
                    if agent.poll() is None:
                        agent.send_signal(signal.SIGTERM)
                        try:
                            agent.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            os.killpg(agent.pid, signal.SIGKILL)
                            agent.wait()
                    if agent.stdin is not None:
                        agent.stdin.close()

    def test_sigkill_of_agent_parent_stops_child_and_removes_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            directory_path = Path(directory)
            database_path = directory_path / "fake.kdbx"
            socket_path = directory_path / "agent.sock"
            log_path = directory_path / "agent.log"
            owner_output = directory_path / "owner.log"
            make(database_path, "fake-password")
            environment = dict(os.environ)
            environment.update(
                {
                    "NO_COLOR": "1",
                    "KEEPASSBRO_SOCK": os.fspath(socket_path),
                    "KEEPASSBRO_LOG": os.fspath(log_path),
                    "TERM": "dumb",
                }
            )

            child_pid = None
            with owner_output.open("wb") as owner_stream:
                agent = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "keepassbro",
                        "agent",
                        "--db",
                        os.fspath(database_path),
                    ],
                    cwd=_PROJECT_ROOT,
                    env=environment,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=owner_stream,
                    start_new_session=True,
                )
                try:
                    self._unlock(agent, owner_output)
                    self._wait_until(socket_path.exists, agent, "agent did not start")
                    children_path = Path(
                        f"/proc/{agent.pid}/task/{agent.pid}/children"
                    )
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        children = children_path.read_text(encoding="ascii").split()
                        if children:
                            break
                        if agent.poll() is not None:
                            self.fail("agent exited before creating its broker child")
                        time.sleep(0.01)
                    self.assertEqual(len(children), 1, "expected one broker child")
                    child_pid = int(children[0])
                    self.assertTrue(self._process_running(child_pid))

                    stop_deadline = time.monotonic() + 2
                    agent.send_signal(signal.SIGKILL)
                    self.assertEqual(
                        agent.wait(timeout=max(0, stop_deadline - time.monotonic())),
                        -signal.SIGKILL,
                    )
                    while time.monotonic() < stop_deadline and (
                        self._process_running(child_pid) or socket_path.exists()
                    ):
                        time.sleep(0.01)

                    self.assertFalse(self._process_running(child_pid))
                    self.assertFalse(socket_path.exists())
                    last_line = owner_output.read_text(encoding="utf-8").splitlines()[-1]
                    self.assertEqual(
                        last_line,
                        f"\u2022 keepassbro agent stopped (signal {signal.SIGTERM})",
                    )
                finally:
                    if agent.poll() is None:
                        os.killpg(agent.pid, signal.SIGKILL)
                        agent.wait()
                    if child_pid is not None and self._process_running(child_pid):
                        os.kill(child_pid, signal.SIGKILL)
                    if agent.stdin is not None:
                        agent.stdin.close()

    def test_signals_stop_agent_remove_socket_and_preserve_status(self):
        for action, expected_status, stop_signal in (
            ("group-int", 0, None),
            ("parent-term", 128 + signal.SIGTERM, signal.SIGTERM),
            ("parent-hup", 128 + signal.SIGHUP, signal.SIGHUP),
        ):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as directory:
                directory_path = Path(directory)
                database_path = directory_path / "fake.kdbx"
                socket_path = directory_path / "agent.sock"
                log_path = directory_path / "agent.log"
                owner_output = directory_path / "owner.log"
                make(database_path, "fake-password")
                environment = dict(os.environ)
                environment.update(
                    {
                        "NO_COLOR": "1",
                        "KEEPASSBRO_SOCK": os.fspath(socket_path),
                        "KEEPASSBRO_LOG": os.fspath(log_path),
                        "TERM": "dumb",
                    }
                )

                with owner_output.open("wb") as owner_stream:
                    agent = subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "keepassbro",
                            "agent",
                            "--db",
                            os.fspath(database_path),
                        ],
                        cwd=_PROJECT_ROOT,
                        env=environment,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL,
                        stderr=owner_stream,
                        start_new_session=True,
                    )
                    try:
                        self._unlock(agent, owner_output)
                        self._wait_until(socket_path.exists, agent, "agent did not start")
                        if action == "group-int":
                            os.killpg(agent.pid, signal.SIGINT)
                        elif action == "parent-term":
                            agent.send_signal(signal.SIGTERM)
                        else:
                            agent.send_signal(signal.SIGHUP)
                        self.assertEqual(agent.wait(timeout=5), expected_status)
                        self.assertFalse(socket_path.exists())
                        if stop_signal is not None:
                            last_line = owner_output.read_text(
                                encoding="utf-8"
                            ).splitlines()[-1]
                            self.assertEqual(
                                last_line,
                                f"\u2022 keepassbro agent stopped (signal {stop_signal})",
                            )
                    finally:
                        if agent.poll() is None:
                            os.killpg(agent.pid, signal.SIGKILL)
                            agent.wait()
                        if agent.stdin is not None:
                            agent.stdin.close()

    @unittest.skipIf(os.geteuid() == 0, "root can bypass procfs ptrace checks")
    def test_agent_refuses_ptrace_seized_before_hardening(self):
        with tempfile.TemporaryDirectory() as directory:
            directory_path = Path(directory)
            ready_path = directory_path / "sitecustomize.ready"
            release_path = directory_path / "sitecustomize.release"
            owner_output = directory_path / "owner.log"
            sitecustomize = directory_path / "sitecustomize.py"
            sitecustomize.write_text(
                "import os, time\n"
                "open(os.environ['KEEPASSBRO_TEST_READY'], 'wb').close()\n"
                "while not os.path.exists(os.environ['KEEPASSBRO_TEST_RELEASE']):\n"
                "    time.sleep(0.005)\n"
            )
            environment = dict(os.environ)
            previous_pythonpath = environment.get("PYTHONPATH")
            environment["PYTHONPATH"] = os.fspath(directory_path) + (
                os.pathsep + previous_pythonpath if previous_pythonpath else ""
            )
            environment.update(
                {
                    "NO_COLOR": "1",
                    "KEEPASSBRO_TEST_READY": os.fspath(ready_path),
                    "KEEPASSBRO_TEST_RELEASE": os.fspath(release_path),
                    "TERM": "dumb",
                }
            )

            with owner_output.open("wb") as owner_stream:
                agent = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "keepassbro",
                        "agent",
                        "--db",
                        "/unused/test.kdbx",
                    ],
                    cwd=_PROJECT_ROOT,
                    env=environment,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=owner_stream,
                    start_new_session=True,
                )
                traced_status = None
                saw_fork_event = False
                libc = ctypes.CDLL(None, use_errno=True)
                libc.ptrace.restype = ctypes.c_long
                libc.ptrace.argtypes = (
                    ctypes.c_long,
                    ctypes.c_long,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                )
                try:
                    self._wait_until(
                        ready_path.exists,
                        agent,
                        "agent did not pause before CLI startup",
                    )
                    ctypes.set_errno(0)
                    seized = libc.ptrace(
                        0x4206,
                        agent.pid,
                        None,
                        ctypes.c_void_p(2),  # PTRACE_O_TRACEFORK
                    )
                    self.assertEqual(seized, 0, f"PTRACE_SEIZE errno {ctypes.get_errno()}")
                    release_path.touch()

                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and traced_status is None:
                        pid, status = os.waitpid(-1, os.WNOHANG | 0x40000000)
                        if pid == 0:
                            time.sleep(0.005)
                            continue
                        if os.WIFSTOPPED(status):
                            if pid == agent.pid and status >> 16 == 1:
                                saw_fork_event = True
                            ctypes.set_errno(0)
                            self.assertEqual(
                                libc.ptrace(7, pid, None, None),
                                0,
                                f"PTRACE_CONT pid {pid}, errno {ctypes.get_errno()}",
                            )
                        elif pid == agent.pid and (
                            os.WIFEXITED(status) or os.WIFSIGNALED(status)
                        ):
                            traced_status = os.waitstatus_to_exitcode(status)
                            agent.returncode = traced_status

                    self.assertTrue(saw_fork_event, "agent did not reach its fork")
                    self.assertEqual(traced_status, 2)
                    self.assertIn(
                        "a debugger is attached to the broker - not started",
                        owner_output.read_text(encoding="utf-8"),
                    )
                finally:
                    release_path.touch()
                    if agent.poll() is None:
                        os.killpg(agent.pid, signal.SIGKILL)
                        agent.wait(timeout=5)
                    if agent.stdin is not None:
                        agent.stdin.close()

    def _unlock(self, agent, owner_output):
        """Type the master password and the PIN, each after its own prompt."""
        for marker, answer in (
            (b"KeePass master password: ", b"fake-password"),
            (b"Approval PIN (", _FAKE_PIN),
            (b"Repeat the PIN: ", _FAKE_PIN),
        ):
            self._wait_until(
                lambda: marker in owner_output.read_bytes(),
                agent,
                f"agent did not show {marker!r}",
            )
            agent.stdin.write(answer + b"\n")
            agent.stdin.flush()

    def _wait_for_prompt(self, agent, owner_output):
        self._wait_until(
            lambda: "Decision [" in owner_output.read_bytes().decode(
                "utf-8", errors="replace"
            ),
            agent,
            "agent did not show the approval prompt",
        )

    def _wait_until(self, predicate, process, failure):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if predicate():
                return
            if process.poll() is not None:
                self.fail(f"{failure} (agent exited with {process.returncode})")
            time.sleep(0.02)
        self.fail(failure)

    @staticmethod
    def _process_running(pid):
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        except OSError:
            return False
        state = stat.rsplit(")", 1)[1].split()[0]
        return state != "Z"


if __name__ == "__main__":
    unittest.main()
