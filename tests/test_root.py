"""``keepassbro run --root``.

The commands run through the systemd manager of the current user, so no test
needs root. ``KEEPASSBRO_ROOT_TESTS=1`` runs the same tests with real ``sudo -n``.
"""

import base64
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from keepassbro import broker, root
from keepassbro.leftovers import Outcome
from keepassbro.prompt import Prompter


_REAL = os.environ.get("KEEPASSBRO_ROOT_TESTS") == "1"
_REFERENCE = "service/token/password"
_SECRET = "fake-secret-value-81"
_UID = os.getuid()
_USER_ENVIRONMENT = {
    **root._ENVIRONMENT,
    "XDG_RUNTIME_DIR": os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{_UID}"),
}


def _available():
    command = ["systemd-run", "--user", "--scope", "--quiet", "true"]
    if _REAL:
        command = ["sudo", "-n", "true"]
    try:
        return not subprocess.run(
            command,
            env=_USER_ENVIRONMENT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        return False


def _wait_for(condition, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


def _seconds(number):
    """An argument of ``sleep`` that no other test run on this machine has."""
    return f"{60 + number}.{os.getpid()}"


def _running(marker):
    return not subprocess.run(
        ["pgrep", "-f", f"^sleep {marker}$"], stdout=subprocess.DEVNULL
    ).returncode


class _Vault:
    def asks_every_time(self, _reference):
        return False

    def resolve(self, _reference):
        return _SECRET


class _Prompter:
    locked = False

    def __init__(self):
        self.requests = []
        self.statuses = []
        self.decision = "once"

    def ask(self, request):
        self.requests.append(request)
        return self.decision

    def status(self, _symbol, text, _code):
        self.statuses.append(text)

    def notify_granted(self, _request):
        pass

    def idle(self, _request_number=None):
        pass


class _Audit:
    def __init__(self):
        self.records = []

    def write(self, **record):
        self.records.append(record)


class _RootCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(os.path.realpath(directory.name))
        self.prompter = _Prompter()
        self.audit = _Audit()
        self.broker = broker.Broker(
            _Vault(), prompter=self.prompter, audit=self.audit
        )

    def _run(self, *argv, **fields):
        return self.broker.handle(
            {
                "op": "run",
                "why": "root test",
                "env": {},
                "argv": list(argv),
                "cwd": os.fspath(self.root),
                "timeout": 30,
                "root": True,
                **fields,
            },
            os.getpid(),
            [],
        )


class RootRequestTests(_RootCase):
    def test_question_says_root_and_offers_no_hour(self):
        self.prompter.decision = "deny"
        self.assertEqual(self._run("true")["error"], "denied")
        (request,) = self.prompter.requests
        self.assertIs(request["hour_allowed"], False)
        self.assertIs(self.audit.records[-1]["root"], True)
        with open(os.devnull, "w") as output:
            text = Prompter(input=None, output=output)._render(request)
        self.assertIn("RUNS AS ROOT", text)
        self.assertNotIn("h allow for 1 hour", text)
        self.assertNotIn("Script", text)
        self._run("sh", "-c", "true")
        with open(os.devnull, "w") as output:
            text = Prompter(input=None, output=output)._render(self.prompter.requests[-1])
        self.assertIn("not identified or too large\n", text)

    def test_hour_grant_without_root_does_not_allow_root(self):
        self.broker.runner = lambda *_a, **_k: broker.runner_module.Result(
            0, b"", b"", False, False
        )
        self.prompter.decision = "hour"
        fields = {"env": {"TOKEN": _REFERENCE}}
        for _attempt in range(2):
            self.assertTrue(self._run("true", root=False, **fields)["ok"])
        self.assertEqual(len(self.prompter.requests), 1)
        self.prompter.decision = "deny"
        self.assertFalse(self._run("true", **fields)["ok"])
        self.assertEqual(len(self.prompter.requests), 2)

    def test_only_root_may_go_without_secrets_and_it_is_a_boolean(self):
        for fields in ({"root": False}, {"root": 1}, {"root": "yes"}):
            self.assertEqual(self._run("true", **fields)["error"], "bad_request")
        self.assertEqual(self.prompter.requests, [])

    def test_secret_is_neither_an_argument_nor_a_variable_of_sudo(self):
        calls = []

        def runner(argv, *, env, stdin, **_options):
            calls.append((argv, env, stdin.read()))
            return broker.runner_module.Result(0, b"", b"", False, False)

        self.broker.runner = runner
        self._run("true", env={"TOKEN": _REFERENCE})
        ((argv, env, payload),) = calls
        self.assertNotIn(_SECRET, " ".join(argv))
        self.assertNotIn("TOKEN", " ".join(argv))
        self.assertNotIn(_SECRET, str(env))
        self.assertIn(_SECRET.encode(), payload)

    def test_unreadable_group_is_not_an_empty_one(self):
        scopes = self.root / "scopes"
        run = root.RootRun("x", os.fspath(self.root))
        group = scopes / run.unit
        group.mkdir(parents=True)
        (group / "cgroup.procs").mkdir()  # Reading it fails with EISDIR.
        with patch.object(root, "_SCOPES", scopes), patch.object(root, "_signal"):
            self.assertEqual(run.stop(0.2), Outcome(0, 0, False))
        with patch.object(root, "_SCOPES", self.root / "none"), patch.object(
            root, "_signal"
        ):
            self.assertEqual(run.stop(0.2), Outcome(0, 0, False))

    def test_line_of_the_starter_takes_no_room_and_is_cut_out(self):
        run = root.RootRun("x", os.fspath(self.root))
        line = f"{run._token}started\n".encode()

        def result(stdout, stderr, truncated=False):
            def runner(_command, limit, **_options):
                self.assertGreaterEqual(limit, 10 + len(line))
                return broker.runner_module.Result(0, stdout, stderr, truncated, False)

            return run.run(
                runner, ["true"], env={}, executable="/bin/true", identity=[],
                script=None, timeout=1, limit=10,
            )

        for size, truncated in ((9, False), (10, False), (11, True)):
            for output in (
                result(b"", b"lecture\n" + line + b"." * (size - 8)),
                result(b"." * size, line),
            ):
                self.assertEqual(run.state, "started")
                self.assertEqual(
                    len(output.stdout + output.stderr), min(size, 10)
                )
                self.assertNotIn(b"keepassbro-", output.stderr)
                self.assertIs(output.truncated, truncated)

    def test_failed_sudo_is_not_the_exit_code_of_the_command(self):
        sudo = self.root / "sudo"
        sudo.write_text("#!/bin/sh\necho 'sudo: a password\033 is required' >&2; exit 1\n")
        sudo.chmod(0o755)
        for command in ((os.fspath(sudo),), ("/nonexistent/sudo",)):
            with patch.object(root, "_AS_ROOT", command):
                response = self._run("true")
            self.assertEqual(response["error"], "internal_error")
            self.assertIn("as root", response["message"])
            self.assertIs(self.audit.records[-1]["runner_error"], True)
            self.assertIsNone(self.audit.records[-1]["exit"])
        self.assertIn(
            "#1 Could not be started as root: sudo: a password\\x1b is required",
            self.prompter.statuses,
        )


@unittest.skipUnless(_available(), "needs a systemd user manager or sudo -n")
class RootRunTests(_RootCase):
    def setUp(self):
        super().setUp()
        if not _REAL:
            group = Path(
                f"/sys/fs/cgroup/user.slice/user-{_UID}.slice/"
                f"user@{_UID}.service/app.slice"
            )
            for name, value in (
                ("_AS_ROOT", ()),
                ("_MANAGER", ("--user",)),
                ("_SCOPES", group),
                ("_ENVIRONMENT", _USER_ENVIRONMENT),
            ):
                patcher = patch.object(root, name, value)
                patcher.start()
                self.addCleanup(patcher.stop)

    def _output(self, response):
        self.assertTrue(response["ok"], response)
        return base64.b64decode(response["stdout_b64"]).decode()

    def test_environment_exit_code_and_user(self):
        response = self._run(
            "sh", "-c", 'id -u; env; echo "$1"; pwd; exit 7', "sh", "$HOME  %h",
            env={"TOKEN": _REFERENCE},
            pass_env={"EXTRA": "a b"},
        )
        output = self._output(response).splitlines()
        self.assertEqual(response["exit"], 7)
        self.assertEqual(output[0], "0" if _REAL else str(_UID))
        self.assertEqual(output[-2:], ["$HOME  %h", str(self.root)])
        environment = dict(line.split("=", 1) for line in output[1:-2])
        self.assertEqual(environment["TOKEN"], "[hidden:TOKEN]")
        self.assertEqual(environment["EXTRA"], "a b")
        self.assertEqual(environment["HOME"], "/root")
        self.assertEqual(environment["USER"], "root")
        self.assertEqual(environment["PATH"], broker._COMMAND_PATH)
        self.assertNotIn("TMPDIR", environment)
        self.assertFalse([name for name in environment if name.startswith("SUDO")])

    def test_command_gets_an_empty_input_and_default_signals(self):
        response = self._run("sh", "-c", "wc -c; yes | head -1; grep SigIgn /proc/$$/status")
        size, line, ignored = self._output(response).splitlines()
        self.assertEqual((size, line), ("0", "y"))
        self.assertEqual(int(ignored.split()[1], 16), 0)

    def test_missing_program_is_reported_without_a_traceback(self):
        script = self.root / "broken"
        script.write_text("#!/nonexistent/interpreter\n")
        script.chmod(0o755)
        response = self._run(os.fspath(script))
        self.assertEqual(response["exit"], 126)
        self.assertEqual(
            base64.b64decode(response["stderr_b64"]),
            b"keepassbro: cannot start the command: No such file or directory\n",
        )

    def test_detached_process_with_a_cleared_environment_is_stopped(self):
        response = self._run(
            "sh", "-c",
            f"env -i setsid sleep {_seconds(1)} >/dev/null 2>&1 & "
            f"while ! pgrep -f '^sleep {_seconds(1)}$' >/dev/null; "
            "do sleep 0.05; done; exit 3",
        )
        self.assertEqual(response["exit"], 3)
        self.assertFalse(_running(_seconds(1)))
        self.assertGreaterEqual(self.audit.records[-1]["leftover_processes"], 1)

    def test_leftover_process_that_ignores_the_first_signal_is_stopped(self):
        started = time.monotonic()
        response = self._run(
            "sh", "-c",
            f"(trap '' TERM; exec setsid sleep {_seconds(4)}) >/dev/null 2>&1 & "
            f"while ! pgrep -f '^sleep {_seconds(4)}$' >/dev/null; "
            "do sleep 0.05; done; exit 3",
        )
        self.assertEqual(response["exit"], 3)
        self.assertLess(time.monotonic() - started, 8)
        self.assertFalse(_running(_seconds(4)))
        self.assertIn("#1 Stopped 1 leftover process", self.prompter.statuses)

    def test_timeout_stops_the_command(self):
        started = time.monotonic()
        response = self._run(
            "sh", "-c", f"trap '' TERM; sleep {_seconds(2)}; sleep {_seconds(2)}",
            timeout=2,
        )
        self.assertEqual(response["error"], "timeout")
        self.assertLess(time.monotonic() - started, 13)
        self.assertFalse(_running(_seconds(2)))

    def test_shutdown_stops_a_running_command(self):
        thread = threading.Thread(target=self._run, args=("sleep", _seconds(3)))
        thread.start()
        self.assertTrue(_wait_for(lambda: _running(_seconds(3))))
        started = time.monotonic()
        self.broker.shutdown()
        self.assertLess(time.monotonic() - started, 5)
        self.assertFalse(_running(_seconds(3)))
        thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_shutdown_before_the_scope_exists_prevents_the_start(self):
        runner = self.broker.runner

        def late(*arguments, **options):
            # The whole shutdown happens before systemd-run is even started.
            self.broker.shutdown()
            return runner(*arguments, **options)

        self.broker.runner = late
        with patch.object(broker, "_SHUTDOWN_SECONDS", 0.3):
            response = self._run("touch", "started")
        self.assertEqual(response["error"], "stopping")
        self.assertIs(self.audit.records[-1]["broker_stopping"], True)
        self.assertFalse((self.root / "started").exists())

    def test_command_that_knows_the_token_cannot_change_its_state(self):
        runs = []
        init = root.RootRun.__init__

        def remember(run, *arguments):
            init(run, *arguments)
            runs.append(run)

        runner = self.broker.runner

        def leak(*arguments, **options):
            (self.root / "token").write_text(runs[0]._token)
            return runner(*arguments, **options)

        self.broker.runner = leak
        with patch.object(root.RootRun, "__init__", remember):
            response = self._run("sh", "-c", 'echo "$(cat token)changed" >&2; exit 4')
        self.assertEqual(response.get("exit"), 4, response)

    def test_shutdown_reports_the_rest_of_an_ended_command(self):
        with patch.object(root, "_signal"), patch.object(root.RootRun.stop, "__defaults__", (0.2,)):
            self._run(
                "sh", "-c",
                f"setsid sleep {_seconds(9)} >/dev/null 2>&1 & "
                f"while ! pgrep -f '^sleep {_seconds(9)}$' >/dev/null; "
                "do sleep 0.05; done",
            )
            self.assertIs(self.broker.shutdown(), True)
        for run in self.broker._root_left:
            run.stop()
        self.assertIs(self.broker.shutdown(), False)
        self.assertFalse(_running(_seconds(9)))

    def test_hidden_gate_is_reported_as_a_possible_start(self):
        runner = self.broker.runner
        results = []

        def late(*arguments, **options):
            ((directory, _run),) = self.broker._runs.values()
            os.rename(directory, self.root / "moved")
            results.append(self.broker.shutdown())
            return runner(*arguments, **options)

        self.broker.runner = late
        with patch.object(broker, "_SHUTDOWN_SECONDS", 0.3):
            self._run("true")
        self.assertEqual(results, [True])

    def _tamper(self, action):
        """Run a command; ``action`` gets the gate path once it has started."""
        gates = []
        opened = root.RootRun.open_gate

        def open_gate(run):
            gates.append(run.gate)
            opened(run)

        def wait():
            if _wait_for(lambda: (self.root / "started").exists()):
                action(Path(gates[0]))
                (self.root / "go").touch()

        thread = threading.Thread(target=wait)
        with patch.object(root.RootRun, "open_gate", open_gate):
            thread.start()
            response = self._run(
                "sh", "-c",
                f"(trap '' TERM; exec setsid sleep {_seconds(7)}) >/dev/null 2>&1 & "
                "touch started; while [ ! -e go ]; do sleep 0.02; done; "
                'echo "$TOKEN" >&2; exit 4',
                env={"TOKEN": _REFERENCE},
            )
            thread.join()
        return response

    def test_agent_cannot_make_a_finished_command_look_not_started(self):
        for action in (
            Path.touch,
            Path.mkdir,
            lambda gate: gate.with_name(gate.name + "-changed").touch(),
            lambda gate: gate.parent.rename(self.root / "moved"),
        ):
            for name in ("started", "go"):
                (self.root / name).unlink(missing_ok=True)
            response = self._tamper(action)
            self.assertEqual(response.get("exit"), 4, response)
            self.assertEqual(
                base64.b64decode(response["stderr_b64"]), b"[hidden:TOKEN]\n"
            )
            self.assertEqual(self.audit.records[-1]["exit"], 4)
            self.assertFalse(_running(_seconds(7)))
            self.assertNotIn(_SECRET, str(self.prompter.statuses))

    def test_removed_gate_is_a_cancelled_start(self):
        runner = self.broker.runner

        def cancelled(*arguments, **options):
            for run_directory, _run in self.broker._runs.values():
                os.unlink(os.path.join(run_directory, root._GATE_NAME))
            return runner(*arguments, **options)

        self.broker.runner = cancelled
        self.assertEqual(self._run("true")["error"], "internal_error")
        self.assertIn("cancelled", self.prompter.statuses[-1])

    def test_timeout_before_the_start_is_a_timeout(self):
        self.assertEqual(self._run("true", timeout=0)["error"], "timeout")
        self.assertIs(self.audit.records[-1]["timed_out"], True)
        self.assertNotIn("runner_error", self.audit.records[-1])

    def test_shutdown_says_that_a_root_command_still_runs(self):
        thread = threading.Thread(target=self._run, args=("sleep", _seconds(8)))
        thread.start()
        self.assertTrue(_wait_for(lambda: _running(_seconds(8))))
        for failure in (None, RuntimeError):
            with patch.object(root, "_signal", side_effect=failure), patch.object(
                broker, "_SHUTDOWN_SECONDS", 0.5
            ):
                self.assertIs(self.broker.shutdown(), True)
        self.assertIs(self.broker.shutdown(), False)
        thread.join(10)
        self.assertFalse(_running(_seconds(8)))

    def test_script_replaced_after_the_last_check_is_not_run(self):
        script = self.root / "s.sh"
        script.write_text("#!/bin/sh\ntouch original\n")
        script.chmod(0o755)
        runner = self.broker.runner
        for argv in ((os.fspath(script),), ("sh", os.fspath(script))):

            def late(*arguments, **options):
                script.write_text("#!/bin/sh\ntouch replaced\n")
                return runner(*arguments, **options)

            script.write_text("#!/bin/sh\ntouch original\n")
            self.broker.runner = late
            response = self._run(*argv)
            self.assertEqual(response["error"], "executable_changed")
            self.assertIs(self.audit.records[-1]["executable_changed"], True)
        self.assertEqual([path.name for path in self.root.iterdir()], ["s.sh"])

    def test_shutdown_stops_many_stubborn_commands_in_time(self):
        code = f"trap '' TERM; while :; do sleep {_seconds(5)}; done"
        threads = [
            threading.Thread(target=self._run, args=("sh", "-c", code))
            for _number in range(6)
        ]
        threads.append(threading.Thread(target=self._run, args=("sleep", _seconds(6))))
        for thread in threads:
            thread.start()
        count = lambda: int(
            subprocess.run(
                ["pgrep", "-c", "-f", f"^sleep ({_seconds(5)}|{_seconds(6)})$"],
                capture_output=True,
            ).stdout
        )
        self.assertTrue(_wait_for(lambda: count() == 7, 20))
        started = time.monotonic()
        self.broker.shutdown()
        self.assertLess(time.monotonic() - started, 4)
        for thread in threads:
            thread.join(10)
        self.assertEqual(count(), 0)


if __name__ == "__main__":
    unittest.main()
