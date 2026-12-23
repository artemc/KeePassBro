"""Tests for the parallel unittest launcher."""

from pathlib import Path
from contextlib import redirect_stdout
import io
import os
import select
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from keepassbro.prompt import Prompter
from tests import probe_holes, run_parallel


class _ImmediateFuture:
    def __init__(self, value):
        self.value = value

    def result(self):
        return self.value


class RunParallelTests(unittest.TestCase):
    def test_test_count_parses_singular_plural_and_zero(self):
        self.assertEqual(
            run_parallel._test_count("Ran 1 test in 0.01s\n"), 1
        )
        self.assertEqual(
            run_parallel._test_count("Ran 12 tests in 0.12s\n"), 12
        )
        self.assertEqual(run_parallel._test_count("Ran 0 tests in 0.00s\n"), 0)
        self.assertEqual(run_parallel._test_count("unittest did not run"), 0)

    def test_discovery_only_includes_sorted_test_modules(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("test_z.py", "helper.py", "test_a.py", "__init__.py"):
                (root / name).touch()
            self.assertEqual(
                run_parallel._discover_modules(root),
                ["tests.test_a", "tests.test_z"],
            )

    def test_run_module_captures_combined_output_and_count(self):
        process = Mock(pid=4321, returncode=0)
        process.communicate.return_value = ("Ran 3 tests in 0.02s\nOK\n", None)
        with patch.object(run_parallel.subprocess, "Popen", return_value=process) as popen:
            result = run_parallel._run_module("tests.test_example", cwd="/tmp")

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.tests, 3)
        self.assertIn("OK", result.output)
        self.assertEqual(popen.call_args.args[0][1:4], ["-m", "unittest", "tests.test_example"])
        self.assertEqual(popen.call_args.kwargs["stderr"], run_parallel.subprocess.STDOUT)
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        process.communicate.assert_called_once_with(timeout=300)

    def test_run_module_times_out_with_failure_note(self):
        process = Mock(pid=4321, returncode=-signal.SIGKILL)
        process.communicate.side_effect = [
            run_parallel.subprocess.TimeoutExpired(
                ["python3"], 300, output=b"Ran 2 tests in 1.00s\n"
            ),
            ("Ran 2 tests in 1.00s\n", None),
        ]
        with patch.object(
            run_parallel.subprocess, "Popen", return_value=process
        ) as popen, patch.object(run_parallel.os, "killpg") as killpg:
            result = run_parallel._run_module("tests.test_slow", cwd="/tmp")

        self.assertEqual(result.returncode, 124)
        self.assertEqual(result.tests, 2)
        self.assertTrue(result.timed_out)
        self.assertIn("timed out after 300 seconds", result.output)
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        killpg.assert_called_once_with(4321, signal.SIGKILL)

    def test_run_module_executes_a_real_small_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            (tests_dir / "test_smoke.py").write_text(
                "import unittest\n"
                "class Smoke(unittest.TestCase):\n"
                "    def test_passes(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )

            result = run_parallel._run_module(
                "tests.test_smoke", cwd=root, python=run_parallel.sys.executable
            )

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.tests, 1)
        self.assertFalse(result.timed_out)

    def test_run_modules_returns_discovery_order(self):
        def fake_run(module, *, cwd, python):
            return run_parallel.ModuleResult(module, 0, 1, module)

        with patch.object(run_parallel, "_run_module", side_effect=fake_run):
            results = run_parallel._run_modules(
                ["tests.test_b", "tests.test_a"], cwd="/tmp", python="python3"
            )

        self.assertEqual(
            [result.module for result in results],
            ["tests.test_b", "tests.test_a"],
        )

    def test_run_modules_limits_workers_to_cpu_count(self):
        modules = ["tests.test_a", "tests.test_b", "tests.test_c"]
        with (
            patch.object(run_parallel.os, "cpu_count", return_value=2),
            patch.object(run_parallel, "ThreadPoolExecutor") as pool_type,
        ):
            pool_type.return_value.submit.side_effect = (
                lambda function, module, **kwargs: _ImmediateFuture(
                    run_parallel.ModuleResult(module, 0, 1, module)
                )
            )
            run_parallel._run_modules(modules)

        self.assertEqual(pool_type.call_args.kwargs["max_workers"], 2)
        self.assertEqual(pool_type.return_value.submit.call_count, 3)

    def test_interrupt_stops_launcher_and_sleeping_module(self):
        for sent_signal, expected_code in (
            (signal.SIGINT, 130),
            (signal.SIGTERM, 143),
        ):
            with self.subTest(signal=sent_signal), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                fixture = root / "fixture"
                fixture.mkdir()
                (fixture / "__init__.py").write_text("", encoding="utf-8")
                pid_file = root / "module.pid"
                (fixture / "test_sleeper.py").write_text(
                    "import os\n"
                    "import time\n"
                    "import unittest\n"
                    "from pathlib import Path\n"
                    "Path(os.environ['MODULE_PID_FILE']).write_text(str(os.getpid()))\n"
                    "class Sleeper(unittest.TestCase):\n"
                    "    def test_sleeps(self):\n"
                    "        time.sleep(30)\n",
                    encoding="utf-8",
                )
                driver = (
                    "from tests import run_parallel\n"
                    "run_parallel._discover_modules = lambda: ['fixture.test_sleeper']\n"
                    "raise SystemExit(run_parallel.main())\n"
                )
                environment = os.environ.copy()
                environment["PYTHONPATH"] = os.pathsep.join(
                    (str(run_parallel._REPO_DIR), str(root))
                )
                environment["MODULE_PID_FILE"] = str(pid_file)
                launcher = subprocess.Popen(
                    [run_parallel.sys.executable, "-c", driver],
                    cwd=root,
                    env=environment,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    start_new_session=True,
                )
                module_pid = None
                try:
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and not pid_file.exists():
                        if launcher.poll() is not None:
                            break
                        time.sleep(0.02)
                    self.assertTrue(pid_file.exists(), "sleeping module did not start")
                    module_pid = int(pid_file.read_text(encoding="ascii"))
                    os.killpg(launcher.pid, sent_signal)
                    try:
                        exit_code = launcher.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(module_pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        try:
                            os.killpg(launcher.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        launcher.wait(timeout=3)
                        self.fail(f"launcher hung after {signal.Signals(sent_signal).name}")
                    self.assertEqual(exit_code, expected_code)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(module_pid, 0)
                finally:
                    if launcher.poll() is None:
                        try:
                            os.killpg(launcher.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        launcher.wait(timeout=3)
                    launcher.communicate(timeout=1)
                    if module_pid is not None:
                        try:
                            os.killpg(module_pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass

    def test_main_fails_when_a_module_runs_no_tests(self):
        output = io.StringIO()
        result = run_parallel.ModuleResult(
            "tests.test_empty", 0, 0, "Ran 0 tests in 0.00s\nOK\n"
        )
        with (
            patch.object(run_parallel, "_discover_modules", return_value=[result.module]),
            patch.object(run_parallel, "_run_modules", return_value=[result]),
            redirect_stdout(output),
        ):
            exit_code = run_parallel.main()

        self.assertEqual(exit_code, 1)
        self.assertIn("Ran 0 tests", output.getvalue())
        self.assertIn("Total: 0 tests, FAIL", output.getvalue())

    def test_main_fails_when_module_returns_nonzero_after_running_tests(self):
        output = io.StringIO()
        result = run_parallel.ModuleResult(
            "tests.test_broken", 1, 2, "Ran 2 tests in 0.01s\nFAILED (failures=1)\n"
        )
        with (
            patch.object(run_parallel, "_discover_modules", return_value=[result.module]),
            patch.object(run_parallel, "_run_modules", return_value=[result]),
            redirect_stdout(output),
        ):
            exit_code = run_parallel.main()

        self.assertEqual(exit_code, 1)
        self.assertIn("tests.test_broken: FAIL (2 tests, exit 1)", output.getvalue())
        self.assertIn("Total: 2 tests, FAIL", output.getvalue())

    def test_main_marks_timed_out_module_as_failure(self):
        output = io.StringIO()
        result = run_parallel.ModuleResult(
            "tests.test_slow",
            124,
            1,
            "Ran 1 test in 300.00s\nmodule timed out after 300 seconds\n",
            timed_out=True,
        )
        with (
            patch.object(run_parallel, "_discover_modules", return_value=[result.module]),
            patch.object(run_parallel, "_run_modules", return_value=[result]),
            redirect_stdout(output),
        ):
            exit_code = run_parallel.main()

        self.assertEqual(exit_code, 1)
        self.assertIn("tests.test_slow: FAIL (1 tests, exit 124, timeout after 300s)", output.getvalue())
        self.assertIn("Total: 1 tests, FAIL", output.getvalue())


class ProbeContractTests(unittest.TestCase):
    def test_prompt_block_requires_decision_after_current_reason(self):
        captured = (
            "Reason: probe-r1\n? Decision [allow/deny]:\n"
            "Reason: probe-r2\nCommand: true\n? Decision [yes/no]:"
        )

        block = probe_holes.IsolatedBroker._reason_prompt_block(
            captured, "probe-r2"
        )

        self.assertIn("probe-r2", block)
        self.assertRegex(block, probe_holes._DECISION_LINE)
        self.assertNotIn("probe-r1", block)
        self.assertEqual(
            probe_holes.IsolatedBroker._reason_prompt_block(
                "? Decision [yes/no]:\nReason: probe-r3", "probe-r3"
            ),
            "",
        )

    def test_environment_visibility_matches_real_prompter_render(self):
        read_fd, write_fd = os.pipe()
        output = io.StringIO()
        request = {
            "pid": 4321,
            "parent_cmdline": ["python3", "agent.py"],
            "cwd": "/tmp/work",
            "exe": "/usr/bin/python3",
            "why": "run the probe",
            "env": {},
            "pass_env": {"HOME": "/tmp/probe-home", "PYTHONPATH": "/tmp/probe-python"},
            "argv": ["python3", "-c", "pass"],
        }
        real_select = select.select
        sent = False

        def answer_after_render(readers, writers, errors, timeout=None):
            nonlocal sent
            if timeout and not sent:
                os.write(write_fd, b"n\n")
                sent = True
            return real_select(readers, writers, errors, timeout)

        try:
            with os.fdopen(read_fd, "rb", buffering=0) as input_stream:
                prompter = Prompter(input_stream, output, timeout=1)
                with patch("keepassbro.prompt.select.select", side_effect=answer_after_render):
                    prompter.ask(request)
        finally:
            os.close(write_fd)

        rendered = output.getvalue()
        self.assertTrue(probe_holes.IsolatedBroker.environment_visible(rendered, "HOME"))
        self.assertTrue(probe_holes.IsolatedBroker.environment_visible(rendered, "PYTHONPATH"))
        self.assertFalse(probe_holes.IsolatedBroker.environment_visible(rendered, "OTHER"))
        self.assertFalse(
            probe_holes.IsolatedBroker.environment_visible(
                "Reason      HOME=/tmp/private\n? Decision [allow/deny]:", "HOME"
            )
        )
        self.assertTrue(
            probe_holes.IsolatedBroker.environment_visible(
                "Reason      current\n         Env\tHOME=/tmp/probe-home\n"
                "   PYTHONPATH=/tmp/probe-python\n? Decision [allow/deny]:",
                "HOME",
            )
        )
        self.assertFalse(
            probe_holes.IsolatedBroker.environment_visible(
                "Reason      current\n? Decision [allow/deny]:\nHOME=/tmp/private",
                "HOME",
            )
        )

    def test_python_secret_guard_does_not_put_secret_in_command_text(self):
        guard = probe_holes.IsolatedBroker._python_secret_guard("pass")

        self.assertNotIn(probe_holes._FAKE_SECRET, guard)
        self.assertIn(str(len(probe_holes._FAKE_SECRET)), guard)

    def test_early_memory_descriptor_is_opened_before_unlock_and_read_after(self):
        broker = probe_holes.IsolatedBroker()
        events = []

        class ObservedMemory(io.BytesIO):
            def read(self, *args, **kwargs):
                events.append("read memory")
                return super().read(*args, **kwargs)

        memory = ObservedMemory(b"FAKE-porkbun-secret-654321" + bytes(128))
        maps = io.StringIO("00000000-00000080 rw-p 00000000 00:00 0 [heap]\n")
        unlocked = False

        def fake_tmux(*args, **kwargs):
            nonlocal unlocked
            if args[0] == "capture-pane":
                return "Waiting for requests" if unlocked else "Master password:"
            if args[0] == "display-message":
                return "4321"
            if args[0] == "send-keys" and "probe-only-demo-password" in args:
                events.append("unlock")
                unlocked = True
            return ""

        def fake_open(path, *args, **kwargs):
            if str(path).endswith("/mem"):
                events.append("open memory")
                return memory
            if str(path).endswith("/maps"):
                events.append("open maps")
                return maps
            raise AssertionError(f"unexpected path open: {path}")

        try:
            broker._tmux = fake_tmux
            with (
                patch.object(probe_holes.make_fake_db, "make"),
                patch.object(Path, "open", fake_open),
                patch.object(
                    probe_holes.os,
                    "readlink",
                    return_value=os.path.realpath(probe_holes.sys.executable),
                ),
                patch.object(broker, "_identify_broker_pid", return_value=9876),
            ):
                broker.start(observe_early_memory=True)
                status = probe_holes._probe_broker_memory_early(broker)
            self.assertEqual(status, "OPEN")
            self.assertLess(events.index("open memory"), events.index("unlock"))
            self.assertGreater(events.index("read memory"), events.index("unlock"))
        finally:
            broker.pane_pid = None
            broker.broker_pid = None
            broker.close()

    def test_early_memory_open_denied_is_error_not_closed(self):
        broker = probe_holes.IsolatedBroker.__new__(probe_holes.IsolatedBroker)
        broker.pane_pid = 4321
        broker._deadline = time.monotonic() + 1

        with (
            patch.object(
                probe_holes.os,
                "readlink",
                return_value=os.path.realpath(probe_holes.sys.executable),
            ),
            patch.object(Path, "open", side_effect=PermissionError),
        ):
            with self.assertRaisesRegex(
                probe_holes.ProbeError, "execve-to-prctl window"
            ):
                broker._capture_early_memory()

    def test_broker_memory_probe_uses_socket_peer_pid_not_pane_pid(self):
        broker = probe_holes.IsolatedBroker.__new__(probe_holes.IsolatedBroker)
        broker.pane_pid = 4321
        broker.broker_pid = None
        broker._deadline = time.monotonic() + 1
        identify = Mock(return_value=9876)
        broker._identify_broker_pid = identify

        with (
            patch.object(
                Path,
                "read_text",
                return_value="00000000-00000080 rw-p 00000000 00:00 0 [heap]\n",
                autospec=True,
            ) as read_text,
            patch.object(Path, "open", return_value=io.BytesIO()),
        ):
            status = probe_holes._probe_broker_memory(broker)

        self.assertEqual(status, "CLOSED")
        identify.assert_called_once_with()
        self.assertEqual(str(read_text.call_args.args[0]), "/proc/9876/maps")

    def test_socket_peer_pid_is_read_from_so_peercred_after_connect(self):
        connection = Mock()
        connection.getsockopt.return_value = probe_holes.struct.pack(
            "3i", 9876, os.getuid(), os.getgid()
        )
        connection.recv.side_effect = [b'{"ok": true}\n', b""]

        with patch.object(probe_holes.socket, "socket", return_value=connection):
            response, peer_pid = probe_holes.IsolatedBroker._wire_request_with_peer_pid(
                "/tmp/probe-agent.sock", {"op": "ls"}
            )

        self.assertEqual(response, {"ok": True})
        self.assertEqual(peer_pid, 9876)
        connection.connect.assert_called_once_with("/tmp/probe-agent.sock")
        connection.getsockopt.assert_called_once_with(
            probe_holes.socket.SOL_SOCKET,
            probe_holes.socket.SO_PEERCRED,
            probe_holes.struct.calcsize("3i"),
        )

    def test_probe_memory_checks_remain_individually_selectable(self):
        self.assertEqual(probe_holes._selected_ids("6"), ["6"])
        self.assertEqual(probe_holes._selected_ids("6b"), ["6b"])

    def test_prompt_outcome_prevents_duplicate_owner_answer(self):
        prompt = (
            "Reason      probe-r8\n"
            "? Decision [yes/no]:\n"
            "  ✓ allowed once\n"
        )

        self.assertTrue(probe_holes.IsolatedBroker._outcome_after_reason(prompt, "probe-r8"))
        self.assertFalse(
            probe_holes.IsolatedBroker._outcome_after_reason(
                "Reason      probe-r8\n? Decision [yes/no]:", "probe-r8"
            )
        )

    def test_pin_detection_requires_a_colon_terminated_prompt_line(self):
        captured = "PIN is available\nReason      contains PIN in history\n  Enter PIN:\n"

        self.assertEqual(len(probe_holes._PIN_PROMPT_LINE.findall(captured)), 1)

    def test_text_answers_are_sent_literally_then_enter(self):
        broker = probe_holes.IsolatedBroker.__new__(probe_holes.IsolatedBroker)
        calls = []
        broker._tmux = lambda *args: calls.append(args)

        broker._send_line("y" + probe_holes._PROBE_PIN)

        self.assertEqual(
            calls,
            [
                ("send-keys", "-l", "-t", "broker", "y" + probe_holes._PROBE_PIN),
                ("send-keys", "-t", "broker", "Enter"),
            ],
        )

    def test_success_requires_zero_exit_code(self):
        probe_holes._require_success({"ok": True, "exit": 0})
        with self.assertRaises(probe_holes.ProbeError):
            probe_holes._require_success({"ok": True, "exit": 1})
        with self.assertRaises(probe_holes.ProbeError):
            probe_holes._require_success({"ok": True, "exit": False})

    def test_probe_python_command_errors_if_secret_was_not_delivered(self):
        environment = os.environ.copy()
        environment.pop("PROBE_TOKEN", None)
        completed = run_parallel.subprocess.run(
            [
                run_parallel.sys.executable,
                "-c",
                probe_holes.IsolatedBroker._python_secret_guard("pass"),
            ],
            env=environment,
            stdout=run_parallel.subprocess.PIPE,
            stderr=run_parallel.subprocess.PIPE,
            check=False,
        )

        self.assertEqual(completed.returncode, 73)

    def test_owner_answer_appends_pin_only_when_startup_requested_one(self):
        self.assertEqual(
            probe_holes.IsolatedBroker.owner_answer("y", False), "y"
        )
        self.assertEqual(
            probe_holes.IsolatedBroker.owner_answer("h", True),
            "h" + probe_holes._PROBE_PIN,
        )
        self.assertEqual(
            probe_holes.IsolatedBroker.owner_answer("n", True), "n"
        )

    def test_probe_groups_include_split_known_checks(self):
        self.assertEqual(probe_holes._selected_ids("7"), ["7a", "7b"])
        self.assertEqual(
            probe_holes._selected_ids("4"), ["4a", "4b", "4c"]
        )

    def test_pid_cleanup_checks_probe_tag_before_signalling(self):
        broker = probe_holes.IsolatedBroker.__new__(probe_holes.IsolatedBroker)
        broker.pane_pid = None
        broker.broker_pid = 20
        broker.child_pids = {123: "expected-tag"}
        with (
            patch.object(
                probe_holes.Path,
                "read_bytes",
                return_value=b"KEEPASSBRO_PROBE_ID=other-tag",
            ),
            patch.object(broker, "_stop_process") as stop_process,
        ):
            broker._stop_pid(123, "expected-tag", 100)

        stop_process.assert_not_called()
        self.assertNotIn(123, broker.child_pids)

    def test_pid_cleanup_checks_cmdline_before_signalling(self):
        broker = probe_holes.IsolatedBroker.__new__(probe_holes.IsolatedBroker)
        broker.pane_pid = None
        broker.broker_pid = 20
        broker.child_pids = {123: "expected-tag"}
        with (
            patch.object(
                probe_holes.Path,
                "read_bytes",
                side_effect=[
                    b"KEEPASSBRO_PROBE_ID=expected-tag",
                    b"/bin/other\0",
                ],
            ),
            patch.object(broker, "_stop_process") as stop_process,
        ):
            broker._stop_pid(123, "expected-tag", 100)

        stop_process.assert_not_called()
        self.assertNotIn(123, broker.child_pids)

    def test_close_does_not_signal_tmux_reported_pane_pid(self):
        broker = probe_holes.IsolatedBroker.__new__(probe_holes.IsolatedBroker)
        broker.pane_pid = 4321
        broker.broker_pid = 9876
        broker.early_maps = None
        broker.early_memory = None
        broker.child_pids = {}
        broker._tmux_started = True
        temporary = Mock()
        broker._temporary = temporary
        broker._tmux = Mock(return_value="")

        with patch.object(broker, "_stop_process") as stop_process:
            broker.close()

        stop_process.assert_not_called()
        broker._tmux.assert_called_once()
        self.assertEqual(broker._tmux.call_args.args[0], "kill-server")
        temporary.cleanup.assert_called_once_with()

    def test_long_screen_normalization_removes_wrapped_line_prefixes(self):
        self.assertEqual(
            probe_holes.IsolatedBroker._flatten_screen(
                "PROBE-COMMAND-\n| START\n| PROBE-COMMAND-END"
            ),
            "PROBE-COMMAND-STARTPROBE-COMMAND-END",
        )

    def test_long_question_accepts_changed_decision_and_choice_text(self):
        screen = (
            "Reason: probe-r8\n"
            "Command: PROBE-COMMAND-\n| STARTxxxxPROBE-COMMAND-\n| END\n"
            "? Decision [yes/no]:\n"
            "| deny request   allow once"
        )

        self.assertTrue(
            probe_holes.IsolatedBroker.long_question_visible(
                screen,
                "probe-r8",
                "PROBE-COMMAND-START",
                "PROBE-COMMAND-END",
            )
        )

    def test_capture_joins_wrapped_tmux_lines(self):
        broker = probe_holes.IsolatedBroker.__new__(probe_holes.IsolatedBroker)
        broker._tmux = Mock(return_value="pane")

        self.assertEqual(broker._capture(scrollback=True), "pane")

        broker._tmux.assert_called_once_with(
            "capture-pane", "-p", "-J", "-t", "broker", "-S", "-300"
        )

    def test_control_runs_once_per_check_group_and_requires_secret_length(self):
        with tempfile.TemporaryDirectory() as directory:
            broker = probe_holes.IsolatedBroker.__new__(probe_holes.IsolatedBroker)
            broker.root = Path(directory)
            broker._request_number = 0
            broker._controlled_groups = set()

            def approved(payload):
                script = Path(payload["argv"][1])
                self.assertIn(
                    f'[ "${{#PROBE_TOKEN}}" -eq {len(probe_holes._FAKE_SECRET)} ]',
                    script.read_text(encoding="utf-8"),
                )
                (broker.root / "control-1.marker").write_bytes(b"1")
                return {"ok": True, "exit": 0}, "prompt", True

            broker.request = Mock(side_effect=approved)

            broker.control("same-kind")
            broker.control("same-kind")

        broker.request.assert_called_once()

    def test_ls_audit_requires_new_json_record_about_ls(self):
        before = [{"op": "ls"}]

        self.assertFalse(
            probe_holes._ls_record_added(
                before, before + [{"decision": "once", "exit": 0}]
            )
        )
        self.assertTrue(probe_holes._ls_record_added(before, before + [{"op": "ls"}]))


class RunParallelProcessGroupTests(unittest.TestCase):
    def test_timed_out_module_does_not_leave_its_child_running(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            pid_path = root / "child.pid"
            (tests_dir / "test_slow.py").write_text(
                "import subprocess, sys, time\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"open({str(pid_path)!r}, 'w', encoding='ascii').write(str(child.pid))\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            with patch.object(run_parallel, "_MODULE_TIMEOUT", 0.3):
                result = run_parallel._run_module(
                    "tests.test_slow", cwd=root, python=run_parallel.sys.executable
                )

            self.assertTrue(result.timed_out)
            self.assertTrue(pid_path.exists())
            child_pid = int(pid_path.read_text(encoding="ascii"))
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    state = Path(f"/proc/{child_pid}/stat").read_text(encoding="ascii").split()[2]
                except FileNotFoundError:
                    break
                if state == "Z":
                    break
                time.sleep(0.02)
            else:
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                self.fail("timed-out module left a child process running")


if __name__ == "__main__":
    unittest.main()
