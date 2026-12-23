"""Processes left by a command, and commands running when the broker stops."""

import base64
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from keepassbro import broker, cli, leftovers
from keepassbro.leftovers import RUN_ID_NAME, stop_marked
from keepassbro.runner import Result


_REFERENCE = "service/token/password"


def _alive(pid):
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except OSError:
        return False
    return text.rsplit(")", 1)[1].split()[0] not in "ZX"


def _wait_for(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


class StopMarkedTests(unittest.TestCase):
    def setUp(self):
        # Test runs in parallel must not stop each other's processes.
        self.run_id = secrets.token_hex(8)

    def _sleeper(self, run_id, code="import time; time.sleep(60)"):
        process = subprocess.Popen(
            [sys.executable, "-c", code],
            env={**os.environ, RUN_ID_NAME: run_id},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
        )
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def test_only_the_given_run_is_stopped(self):
        mine, longer, other = (
            self._sleeper(run_id) for run_id in (self.run_id, self.run_id + "b", "b" + self.run_id)
        )
        self.assertEqual(stop_marked((self.run_id,)), (1, 0, True))
        self.assertEqual(mine.wait(timeout=5), -signal.SIGTERM)
        self.assertIsNone(longer.poll())
        self.assertIsNone(other.poll())
        self.assertEqual(stop_marked(()), (0, 0, True))
        self.assertEqual(stop_marked(("absent" + self.run_id,)), (0, 0, True))

    def test_process_that_ignores_sigterm_is_killed(self):
        process = self._sleeper(
            self.run_id,
            "import signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "print('ready', flush=True)\n"
            "time.sleep(60)",
        )
        process.stdout.readline()
        self.assertEqual(stop_marked((self.run_id,)), (1, 0, True))
        self.assertEqual(process.wait(timeout=5), -signal.SIGKILL)

    def test_search_ends_when_a_process_cannot_be_stopped(self):
        self._sleeper(self.run_id)
        with patch.object(
            leftovers.signal, "pidfd_send_signal", side_effect=PermissionError
        ):
            self.assertEqual(stop_marked((self.run_id,), 0.2), (0, 1, True))

    def test_failed_search_is_not_an_empty_result(self):
        process = self._sleeper(self.run_id)
        for name in ("listdir", "pidfd_open"):
            with patch.object(leftovers.os, name, side_effect=OSError(24, "x")):
                self.assertEqual(stop_marked((self.run_id,), 0.2), (0, 0, False))
        self.assertIsNone(process.poll())
        real = os.pidfd_open
        failures = [OSError(24, "x")]

        def fail_once(pid):
            if failures:
                raise failures.pop()
            return real(pid)

        with patch.object(leftovers.os, "pidfd_open", fail_once):
            self.assertEqual(stop_marked((self.run_id,)), (1, 0, True))

    def test_found_processes_are_stopped_when_descriptors_run_out(self):
        processes = [self._sleeper(self.run_id) for _ in range(3)]
        mine = {process.pid: process for process in processes}
        real = os.pidfd_open
        opened = []

        def two_at_most(pid):
            if pid in mine and mine[pid].poll() is None:
                if len(opened) == 2:
                    opened.clear()
                    raise OSError(24, "x")
                opened.append(pid)
            return real(pid)

        with patch.object(leftovers.os, "pidfd_open", two_at_most):
            stop_marked((self.run_id,))
        for process in processes:
            self.assertIsNotNone(process.wait(timeout=5))

    def test_one_empty_search_is_not_enough(self):
        process = self._sleeper(self.run_id)
        real = leftovers._marked
        misses = [({}, True)]
        with patch.object(
            leftovers, "_marked", lambda ids: misses.pop() if misses else real(ids)
        ):
            self.assertEqual(stop_marked((self.run_id,)), (1, 0, True))
        self.assertEqual(process.wait(timeout=5), -signal.SIGTERM)

    def test_no_descriptor_is_leaked(self):
        self._sleeper(self.run_id)
        before = len(os.listdir("/proc/self/fd"))
        stop_marked((self.run_id,))
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


class _Vault:
    def asks_every_time(self, _reference):
        return False

    def resolve(self, _reference):
        return "FAKE-secret-value"

    def list(self):
        return []


class _Prompter:
    locked = False

    def __init__(self):
        self.statuses = []

    def ask(self, _request):
        return "once"

    def status(self, _symbol, text, _code):
        self.statuses.append(text)

    def idle(self, _request_number=None):
        pass


class _Audit:
    def __init__(self):
        self.records = []

    def write(self, **record):
        self.records.append(record)


class LeftoverRunTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(os.path.realpath(directory.name))
        self.prompter = _Prompter()
        self.audit = _Audit()
        self.broker = broker.Broker(
            _Vault(), prompter=self.prompter, audit=self.audit
        )

    def _run(self, code, timeout=30):
        return self.broker.handle(
            {
                "op": "run",
                "why": "leftover test",
                "env": {"TOKEN": _REFERENCE},
                "argv": ["sh", "-c", code],
                "cwd": os.fspath(self.root),
                "timeout": timeout,
            },
            os.getpid(),
            [],
        )

    def _pid(self, name):
        path = self.root / name
        self.assertTrue(_wait_for(lambda: path.exists() and path.read_text().strip()))
        return int(path.read_text())

    def _start(self, code):
        responses = []
        thread = threading.Thread(target=lambda: responses.append(self._run(code)))
        thread.start()
        return thread, responses

    def test_detached_processes_are_stopped_and_reported(self):
        sleeper = "sh -c 'echo $$ > {}; exec sleep 60' >/dev/null 2>&1 </dev/null"
        response = self._run(
            f"setsid {sleeper.format('a')} &\n"
            f"(setsid sh -c \"({sleeper.format('b')}) &\" >/dev/null 2>&1 &)\n"
            "while [ ! -s a ] || [ ! -s b ]; do sleep 0.02; done; exit 4"
        )
        self.assertEqual(response["exit"], 4)
        for name in "ab":
            self.assertFalse(_alive(self._pid(name)))
        (count,) = [
            record["leftover_processes"]
            for record in self.audit.records
            if "leftover_processes" in record
        ]
        self.assertGreaterEqual(count, 2)
        self.assertIn(f"#1 Stopped {count} leftover processes", self.prompter.statuses)

    def test_process_that_holds_the_output_does_not_delay_the_answer(self):
        started = time.monotonic()
        response = self._run(
            "echo $$ > main; (echo late; echo $$ >&2; exec sleep 60) & "
            "setsid sh -c 'echo $$ > held; exec sleep 60' & "
            "while [ ! -s held ]; do sleep 0.02; done; exit 6"
        )
        self.assertLess(time.monotonic() - started, 8)
        self.assertEqual(response["exit"], 6)
        self.assertEqual(base64.b64decode(response["stdout_b64"]), b"late\n")
        self.assertFalse(_alive(self._pid("held")))
        self.assertEqual(self.audit.records[-1]["leftover_processes"], 2)

    def test_owner_is_told_what_could_not_be_stopped_or_checked(self):
        for outcome, text in (
            ((0, 3, True), "Leftover processes still running: 3"),
            ((0, 0, False), "Leftover processes could not be checked"),
        ):
            with patch.object(
                broker, "stop_marked", return_value=leftovers.Outcome(*outcome)
            ):
                self.assertTrue(self._run("exit 0")["ok"])
            self.assertTrue(any(text in line for line in self.prompter.statuses))

    def test_remaining_processes_are_counted_and_reported_once(self):
        def runner(*_arguments, on_exit, **_options):
            on_exit()
            return Result(0, b"", b"", False, False)

        self.broker.runner = runner
        with patch.object(
            broker, "stop_marked", return_value=leftovers.Outcome(0, 3)
        ):
            self._run("exit 0")
        self.assertEqual(self.audit.records[-1]["leftover_processes"], 3)
        self.assertEqual(
            sum("still running" in text for text in self.prompter.statuses), 1
        )

    def test_closed_terminal_does_not_hide_the_result(self):
        def closed(symbol, text, code):
            raise OSError(5, "closed")

        self.prompter.status = closed
        response = self._run("setsid sleep 60 >/dev/null 2>&1 & exit 7")
        self.assertEqual(response["exit"], 7)
        self.assertEqual(self.audit.records[-1]["exit"], 7)

    def test_finished_command_does_not_time_out(self):
        response = self._run("sleep 40 & sleep 0.6; exit 5", timeout=1)
        self.assertEqual(response.get("exit"), 5, response)
        self.assertIs(self.audit.records[-1]["timed_out"], False)

    def test_nothing_is_printed_between_registration_and_start(self):
        events = []
        begin, status = self.broker._begin_run, self.prompter.status
        self.broker._begin_run = lambda *a: events.append("begin") or begin(*a)
        self.prompter.status = lambda *a: events.append(a[1]) or status(*a)
        runner = self.broker.runner
        self.broker.runner = lambda *a, **k: events.append("start") or runner(*a, **k)
        self._run("exit 0")
        self.assertEqual(events[events.index("begin") + 1], "start")

    def test_ordinary_command_reports_nothing(self):
        self.assertEqual(self._run("exit 0")["exit"], 0)
        self.assertFalse(any("eftover" in text for text in self.prompter.statuses))
        self.assertNotIn("leftover_processes", self.audit.records[-1])
        self.assertEqual(self.broker._runs, {})

    def test_parallel_run_is_not_touched(self):
        thread, responses = self._start(
            "echo $$ > slow; while [ ! -e go ]; do sleep 0.02; done; exit 5"
        )
        pid = self._pid("slow")
        self._run("setsid sleep 60 >/dev/null 2>&1 &")
        self.assertTrue(_alive(pid))
        (self.root / "go").touch()
        thread.join(timeout=10)
        self.assertEqual(responses[0]["exit"], 5)

    def test_request_cannot_set_the_run_id(self):
        for field in ("env", "pass_env"):
            request = {
                "op": "run",
                "why": "x",
                "env": {"TOKEN": _REFERENCE},
                "argv": ["true"],
                "cwd": "/",
            }
            request[field] = {RUN_ID_NAME: "x"}
            response = self.broker.handle(request, os.getpid(), [])
            self.assertEqual(response["error"], "bad_request")

    def test_shutdown_stops_running_commands_and_refuses_new_ones(self):
        thread, responses = self._start(
            "echo $TMPDIR > dir; echo $$ > main; setsid sh -c 'echo $$ > child;"
            " exec sleep 60' >/dev/null 2>&1 & sleep 60"
        )
        main, child = self._pid("main"), self._pid("child")
        started = time.monotonic()
        self.broker.shutdown()
        self.assertLess(time.monotonic() - started, 4)
        self.assertFalse(_alive(main))
        self.assertFalse(_alive(child))
        self.assertFalse(Path((self.root / "dir").read_text().strip()).exists())
        self.assertIs(self.audit.records[-1]["broker_stopping"], True)
        self.assertIsNotNone(self.audit.records[-1]["exit"])
        thread.join(timeout=10)

        self.assertEqual(self._run("touch late")["error"], "stopping")
        self.assertFalse((self.root / "late").exists())

    def test_shutdown_keeps_its_time_limit_and_cleans_up_after_errors(self):
        self.assertGreater(cli._FORCED_EXIT_SECONDS, broker._SHUTDOWN_SECONDS)
        for failure in (None, OSError(24, "x")):
            directory = self.root / "stuck"
            directory.mkdir()
            self.broker._runs["stuck"] = (os.fspath(directory), None)

            def slow(_runs, limit):
                if failure:
                    raise failure
                time.sleep(limit)

            started = time.monotonic()
            with patch.object(broker, "_SHUTDOWN_SECONDS", 0.3), patch.object(
                broker, "stop_marked", slow
            ):
                try:
                    self.broker.shutdown()
                except OSError:
                    self.assertIsNotNone(failure)
            self.assertLess(time.monotonic() - started, 1)
            self.assertFalse(directory.exists())

    def test_shutdown_removes_files_of_a_run_that_does_not_finish(self):
        leftover = self.root / "tmpdir"
        leftover.mkdir()
        self.broker._runs["stuck"] = (os.fspath(leftover), None)
        with patch.object(broker, "_SHUTDOWN_SECONDS", 0.2):
            self.broker.shutdown()
        self.assertFalse(leftover.exists())


if __name__ == "__main__":
    unittest.main()
