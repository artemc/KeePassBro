"""Approval PIN: hidden input on a real pseudo-terminal, lock and unlock."""

import io
import json
import os
import re
from pathlib import Path
import shutil
import sys
import tempfile
import termios
import threading
import time
import unittest
from unittest.mock import patch

from keepassbro import broker, cli, term
from keepassbro.audit import Audit
from keepassbro.console import Console
from keepassbro.grants import Grants
from keepassbro.prompt import DECISION_TEXT, IDLE_TITLE, QUESTION_TITLES
from keepassbro.prompt import Pin, Prompter, valid_pin
from keepassbro.term import set_title
from keepassbro.vault import Vault
from tests.agent_terminal import PASSWORD as _PASSWORD, PIN as _PIN
from tests.agent_terminal import Terminal as _Terminal
from tests.make_fake_db import make


_REQUEST = {
    "pid": 4321,
    "parent_cmdline": ["agent"],
    "cwd": "/tmp",
    "exe": "/usr/bin/true",
    "why": "pin test",
    "env": {"TOKEN": "porkbun/api-key/password"},
    "argv": ["true"],
}


class PinTests(unittest.TestCase):
    def test_pin_is_4_to_32_printable_ascii_without_spaces(self):
        for value in ("abcd", "1234", "!~aZ", "x" * 32):
            self.assertTrue(valid_pin(value), value)
        for value in ("", "abc", "x" * 33, "ab cd", "abcd\t", "abc\x7f", "пин-код", None):
            self.assertFalse(valid_pin(value), value)

    def test_only_the_whole_pin_matches(self):
        pin = Pin(_PIN)
        self.assertTrue(pin.matches(_PIN))
        for value in ("", _PIN[:-1], _PIN + "x", _PIN.lower(), "1" + _PIN, " " + _PIN):
            self.assertFalse(pin.matches(value))

    def test_pin_is_not_kept_in_the_object_repr_or_error(self):
        pin = Pin(_PIN)
        stored = b"".join(getattr(pin, name) for name in Pin.__slots__)
        self.assertNotIn(_PIN.encode(), stored)
        self.assertNotIn(_PIN, repr(pin) + str(pin))
        self.assertNotEqual(Pin(_PIN)._digest, pin._digest)
        with self.assertRaises(ValueError) as raised:
            Pin("bad pin 99")
        self.assertNotIn("bad pin 99", str(raised.exception))


def _without_pause(test):
    """Ask consecutive questions at once; the pause has its own tests."""
    change = patch("keepassbro.prompt._FOLLOW_UP_PAUSE_SECONDS", 0)
    change.start()
    test.addCleanup(change.stop)


class PinPromptTests(unittest.TestCase):
    def setUp(self):
        _without_pause(self)
        plain = patch.dict(os.environ, {"NO_COLOR": "1"})
        plain.start()
        self.addCleanup(plain.stop)
        self.terminal = _Terminal()
        self.addCleanup(self.terminal.close)
        self.prompter = Prompter(
            self.terminal.input, self.terminal.output, timeout=20, pin=Pin(_PIN)
        )
        self.asked = 0

    def _prompts(self):
        return len(re.findall(r"\n  > |PIN to allow", self.terminal.screen))

    def _wait_prompts(self, count):
        deadline = time.monotonic() + 15
        while self._prompts() < count:
            self.assertLess(time.monotonic(), deadline, "no new prompt")
            time.sleep(0.005)

    def _ask(self, *lines):
        """Type each item only after the question or the next line is shown."""
        shown = self._prompts()
        self.asked += 1
        result = []
        thread = threading.Thread(
            target=lambda: result.append(
                self.prompter.ask(dict(_REQUEST, request_number=self.asked))
            ),
            daemon=True,
        )
        thread.start()
        for number, line in enumerate(lines, 1):
            self._wait_prompts(shown + number)
            # The input flush follows the question; let it finish first.
            time.sleep(0.05)
            self.terminal.type(line)
        thread.join(timeout=25)
        self.assertFalse(thread.is_alive())
        return result[0]

    def test_choice_key_then_pin(self):
        self.assertEqual(self._ask("y", _PIN + "\n"), "once")
        self.terminal.wait("y\r\n  PIN to allow once")
        self.assertEqual(self._ask("m", _PIN + "\n"), "grant")
        self.terminal.wait("m\r\n  PIN to allow for 15 min")
        self.assertEqual(self._ask("n"), "deny")
        self.assertEqual(self._ask("y", "n\n"), "deny")

    def test_choice_and_pin_typed_without_a_pause(self):
        self.assertEqual(self._ask("y" + _PIN + "\n"), "once")
        self.assertEqual(self._ask("m\n" + _PIN + "\n"), "grant")
        self.assertNotIn(_PIN, self.terminal.screen)

    def test_choice_in_another_layout_is_refused(self):
        self.assertEqual(self._ask("\u043d", "\u0442", "n"), "deny")
        self.terminal.wait("Wrong key: check the keyboard layout.", 2)
        self.assertNotIn("PIN to allow", self.terminal.screen)
        self.assertEqual(self._ask("\u0440", "y", "\u0442\n", _PIN + "\n"), "once")
        self.assertEqual(self.prompter._wrong_attempts, 0)

    def test_capital_choice_is_accepted_and_shown_as_typed(self):
        self.assertEqual(self._ask("Y", _PIN + "\n"), "once")
        self.terminal.wait("Y\r\n  PIN to allow once")
        self.assertEqual(self._ask("M", "N\n"), "deny")
        self.terminal.wait("M\r\n  PIN to allow for 15 min")

    def test_pin_in_another_layout_is_not_an_attempt(self):
        typed = "\u0444\u044b\u0432\u0430\u043f\n"
        self.assertEqual(self._ask("y", *[typed] * 4, _PIN + "\n"), "once")
        self.terminal.wait("Check the keyboard layout")
        self.assertNotIn(typed[:3], self.terminal.screen)
        self.assertNotIn("Wrong PIN", self.terminal.screen)

    def test_backspace_corrects_the_pin(self):
        self.assertEqual(self._ask("y", "\u0436\x7f" + _PIN + "zz\x7f\x08\n"), "once")
        self.assertEqual(self._ask("y", "junk\x15" + _PIN + "\n"), "once")

    def test_inserted_hour_choice_is_replaced_and_never_added(self):
        # The agent types m before the owner, who answers y and the PIN.
        self.assertEqual(self._ask("m", "y\n", _PIN + "\n"), "once")
        self.assertEqual(self._ask("m", "y" + _PIN + "\n", "n\n"), "deny")
        # The agent types m after the owner has chosen y.
        self.assertEqual(self._ask("y", "m\n", _PIN + "\n"), "once")
        self.terminal.wait("m is not available after y")

    def test_wrong_keys_give_no_attempt_and_few_hints(self):
        self.assertEqual(
            self._ask("zyn\n" * 40 + "y", *[""] * 5, _PIN + "\n"), "once"
        )
        self.assertEqual(self.terminal.screen.count("Press one of the keys"), 5)
        self.assertEqual(self._ask("\x1b[A", "1hy" + _PIN + "\n", "n"), "deny")

    def test_each_question_rings_the_terminal_bell_once(self):
        self.assertEqual(self._ask("oops\n", "n"), "deny")
        self.assertEqual(self.terminal.screen.count("\a"), 1)
        self.assertEqual(self._ask("n"), "deny")
        self.assertEqual(self.terminal.screen.count("\a"), 2)

    def test_title_blinks_while_a_question_waits(self):
        with patch.dict(os.environ, {"TERM": "xterm"}):
            with patch("keepassbro.prompt._BLINK_SECONDS", 0.05):
                result = []
                thread = threading.Thread(
                    target=lambda: result.append(self.prompter.ask(_REQUEST)), daemon=True
                )
                thread.start()
                for title in QUESTION_TITLES:
                    self.terminal.wait(f"\x1b]0;{title}\x1b\\", 2)
                # A blink between two keystrokes must not lose either.
                self.terminal.type("y" + _PIN[:3])
                self.terminal.wait(QUESTION_TITLES[0], 5)
                self.terminal.type(_PIN[3:] + "\n")
                thread.join(timeout=10)
        self.assertEqual(result, ["once"])
        self.terminal.wait(f"\x1b]0;{IDLE_TITLE}\x1b\\")
        last = self.terminal.screen.rindex("\x1b]0;")
        self.assertTrue(self.terminal.screen[last:].startswith("\x1b]0;KeePassBro\x1b"))
        self.assertEqual(self.terminal.screen.count("\a"), 1)

    def test_time_left_is_rewritten_only_on_the_row_of_the_cursor(self):
        self.prompter.timeout = 90
        with patch.dict(os.environ, {"TERM": "xterm", "COLUMNS": "80"}):
            with patch("keepassbro.prompt._BLINK_SECONDS", 0.3):
                self.assertEqual(self._ask("y", _PIN + "\n"), "once")
        plain = re.sub(r"\x1b\[[0-9;]*m", "", self.terminal.screen)
        self.assertRegex(plain, r"\r  1:(30|2\d) > \x1b\[K")
        self.assertRegex(plain, r"\r  1:(30|2\d) PIN to allow once \(n: deny\): \x1b\[K")
        # The cursor never moves up, where the question is.
        self.assertNotRegex(self.terminal.screen, r"\x1b\[\d*[AFHf]")

    def test_time_left_is_not_shown_where_the_row_could_wrap(self):
        with patch.dict(os.environ, {"TERM": "xterm", "COLUMNS": "50"}):
            self.assertEqual(self._ask("n"), "deny")
        self.assertNotIn("\r  ", self.terminal.screen)

    def test_blinking_does_not_extend_the_timeout(self):
        self.prompter.timeout = 0.3
        started = time.monotonic()
        with patch("keepassbro.prompt._BLINK_SECONDS", 0.05):
            self.assertEqual(self.prompter.ask(_REQUEST), "timeout")
        self.assertLess(time.monotonic() - started, 2)

    def test_stopped_output_does_not_hold_the_title(self):
        with patch.dict(os.environ, {"TERM": "xterm"}):
            termios.tcflow(self.terminal.slave, termios.TCOOFF)
            thread = threading.Thread(
                target=set_title, args=(self.terminal.output, "x"), daemon=True
            )
            thread.start()
            thread.join(timeout=2)
            blocked = thread.is_alive()
            termios.tcflow(self.terminal.slave, termios.TCOON)
            thread.join(timeout=5)
        self.assertFalse(blocked)

    def test_dumb_terminal_gets_no_title(self):
        with patch.dict(os.environ, {"TERM": "dumb"}):
            self.assertEqual(self._ask("n"), "deny")
        self.assertNotIn("\x1b]", self.terminal.screen)

    def test_choice_without_pin_never_approves(self):
        self.assertEqual(self._ask("y", "aaaa\n", "bbbb\n", "cccc\n"), "bad_pin")
        self.terminal.wait("\u2717 Wrong PIN - denied")

    def test_prompter_without_pin_cannot_approve(self):
        self.prompter = Prompter(self.terminal.input, self.terminal.output, timeout=20)
        self.assertEqual(self._ask("y", _PIN + "\n", _PIN + "\n", _PIN + "\n"), "bad_pin")

    def test_typed_lines_are_not_echoed(self):
        self.assertEqual(self._ask("zzz-typo\n", "y", "bad-typo\n", _PIN + "\n"), "once")
        self.terminal.wait("Allowed once")
        self.assertNotIn(_PIN, self.terminal.screen)
        self.assertNotIn("zz", self.terminal.screen)
        self.assertNotIn("bad-typo", self.terminal.screen)

    def test_echo_is_off_for_the_answer_and_restored_after_timeout(self):
        self.assertTrue(self.terminal.echo())
        during = []
        read_answer = self.prompter._read_choice

        def observe(deadline, **options):
            during.append(self.terminal.echo())
            return read_answer(deadline, **options)

        self.prompter.timeout = 0.05
        with patch.object(self.prompter, "_read_choice", observe):
            self.assertEqual(self.prompter.ask(_REQUEST), "timeout")
        self.assertEqual(during, [False])
        self.assertTrue(self.terminal.echo())

    def test_echo_is_restored_after_exception(self):
        class _Failure(Exception):
            pass

        with patch.object(self.prompter, "_read_choice", side_effect=_Failure):
            with self.assertRaises(_Failure):
                self.prompter.ask(_REQUEST)
        self.assertTrue(self.terminal.echo())

    def test_three_bad_requests_in_a_row_lock_until_unlock(self):
        for expected in (False, False, True):
            self.assertEqual(self._ask("y", "aaaa\n", "bbbb\n", "cccc\n"), "bad_pin")
            self.assertEqual(self.prompter.locked, expected)
        self.terminal.wait("Locked after wrong PINs")
        self.assertEqual(self.prompter.ask(_REQUEST), "locked")
        self.assertEqual(self.terminal.screen.count(DECISION_TEXT), 3)

        self.prompter.unlock()
        self.assertFalse(self.prompter.locked)
        self.assertEqual(self._ask("y", _PIN + "\n"), "once")

    def test_only_a_correct_pin_resets_the_count(self):
        self._ask("y", "aaaa\n", "bbbb\n", "cccc\n")
        self._ask("y", "aaaa\n", "bbbb\n", "cccc\n")
        self.assertEqual(self._ask("n"), "deny")
        self.prompter.timeout = 0.05
        self.assertEqual(self.prompter.ask(_REQUEST), "timeout")
        self.prompter.timeout = 20
        self.assertEqual(self._ask("y", "aaaa\n", "bbbb\n", "cccc\n"), "bad_pin")
        self.assertTrue(self.prompter.locked)

    def test_correct_pin_resets_the_count(self):
        self._ask("y", "aaaa\n", "bbbb\n", "cccc\n")
        self._ask("y", "aaaa\n", "bbbb\n", "cccc\n")
        self.assertEqual(self._ask("y", _PIN + "\n"), "once")
        self._ask("y", "aaaa\n", "bbbb\n", "cccc\n")
        self.assertFalse(self.prompter.locked)

    def test_stopping_before_the_third_guess_still_locks(self):
        for _ in range(4):
            self.assertEqual(self._ask("y", "aaaa\n", "bbbb\n", "n\n"), "deny")
        self.assertFalse(self.prompter.locked)
        self.assertEqual(self._ask("y", "cccc\n"), "bad_pin")
        self.assertTrue(self.prompter.locked)

    def test_pin_typed_after_a_timeout_is_not_shown(self):
        console = Console(self.prompter, Grants(), "/nonexistent", self.terminal.output)
        self.prompter.timeout = 0.05
        with term.hidden_input(self.terminal.input):
            self.assertEqual(self.prompter.ask(_REQUEST), "timeout")
            self.assertFalse(self.terminal.echo())
            self.terminal.type("y" + _PIN + "\ng\n")
            for _ in range(2):
                self.assertTrue(self.prompter.idle_command(console.handle, timeout=5))
            self.terminal.wait("No active grants.")
        self.assertIn("Unknown command. Type ? for help.", self.terminal.screen)
        self.assertIn("> g", self.terminal.screen)
        self.assertNotIn(_PIN, self.terminal.screen)
        self.assertTrue(self.terminal.echo())


class FollowUpPauseTests(unittest.TestCase):
    """An answer to one question must not reach the next one."""

    def setUp(self):
        self.terminal = _Terminal()
        self.addCleanup(self.terminal.close)
        self.prompter = Prompter(
            self.terminal.input, self.terminal.output, timeout=20, pin=Pin(_PIN)
        )
        self.results = {}

    def _ask(self, number):
        def ask():
            self.results[number] = self.prompter.ask(
                dict(_REQUEST, request_number=number)
            )

        thread = threading.Thread(target=ask, daemon=True)
        thread.start()
        return thread

    def _finish(self, thread):
        thread.join(timeout=15)
        self.assertFalse(thread.is_alive())

    def test_answer_started_in_the_pause_does_not_approve_the_next_request(self):
        for typed in ("y" + _PIN + "\n", "y" + _PIN):
            with self.subTest(finished_line=typed.endswith("\n")):
                self.terminal._data.clear()
                self.prompter._last_question_ended_at = None
                first = self._ask(1)
                self.terminal.wait(DECISION_TEXT)
                time.sleep(0.05)
                second = self._ask(2)
                # The agent denies its first request while the owner answers.
                self.terminal.type("n\n")
                self.terminal.wait("This is a new request")
                self.terminal.type(typed)
                self.terminal.wait(DECISION_TEXT, 2)
                time.sleep(0.05)
                self.terminal.type("\n" if typed[-1] != "\n" else "")
                self.terminal.type("n\n")
                self._finish(first)
                self._finish(second)
                self.assertEqual(self.results, {1: "deny", 2: "deny"})
                self.assertIn("This is a new request", self.terminal.screen)

    def test_input_typed_in_the_pause_is_not_a_wrong_attempt(self):
        self._deny_first()
        second = self._ask(2)
        self.terminal.wait("This is a new request")
        self.terminal.type("zzz\nzzz\nzz")
        self.terminal.wait(DECISION_TEXT, 2)
        time.sleep(0.05)
        self.terminal.type("y" + _PIN + "\n")
        self._finish(second)
        self.assertEqual(self.results[2], "once")
        self.assertNotIn("Wrong PIN", self.terminal.screen)

    def _deny_first(self):
        first = self._ask(1)
        self.terminal.wait(DECISION_TEXT)
        time.sleep(0.05)
        self.terminal.type("n\n")
        self._finish(first)

    def test_pause_follows_a_timeout_and_does_not_shorten_the_answer_time(self):
        self.prompter.timeout = 0.05
        with patch("keepassbro.prompt._FOLLOW_UP_PAUSE_SECONDS", 0.6):
            self.assertEqual(self.prompter.ask(_REQUEST), "timeout")
            self.prompter.timeout = 0.4
            started = time.monotonic()
            self.assertEqual(self.prompter.ask(_REQUEST), "timeout")
            self.assertGreaterEqual(time.monotonic() - started, 1.0)
        self.terminal.wait("No answer", 2)

    def test_first_and_late_questions_are_not_delayed(self):
        self.prompter.timeout = 0.01
        with patch("keepassbro.prompt.time.sleep") as pause:
            self.prompter.ask(_REQUEST)
            pause.assert_not_called()
            self.prompter._last_question_ended_at -= 3
            self.prompter.ask(_REQUEST)
            pause.assert_not_called()
            self.prompter.ask(_REQUEST)
            pause.assert_called_once_with(1.5)


class HiddenInputTests(unittest.TestCase):
    def setUp(self):
        self.terminal = _Terminal()
        self.addCleanup(self.terminal.close)
        self.before = termios.tcgetattr(self.terminal.slave)

    def _shell_mode(self):
        termios.tcsetattr(self.terminal.slave, termios.TCSANOW, self.before)

    def _mode(self):
        return termios.tcgetattr(self.terminal.slave)

    def test_continue_hides_again_and_the_exit_restores_the_first_mode(self):
        with term.hidden_input(self.terminal.input):
            hidden = self._mode()
            self.assertNotEqual(hidden, self.before)
            self._shell_mode()
            term.hide_input_again()
            self.assertEqual(self._mode(), hidden)
        self.assertEqual(self._mode(), self.before)

    def test_continue_after_the_block_changes_nothing(self):
        with term.hidden_input(self.terminal.input):
            pass
        term.hide_input_again()
        self.assertEqual(self._mode(), self.before)

    def test_nested_block_never_shows_input_when_it_ends(self):
        with term.hidden_input(self.terminal.input):
            hidden = self._mode()
            # The shell turned echo on just before the inner block started.
            self._shell_mode()
            with term.hidden_input(self.terminal.output):
                self.assertEqual(self._mode(), hidden)
            self.assertEqual(self._mode(), hidden)
            term.hide_input_again()
        self.assertEqual(self._mode(), self.before)

    def test_ctrl_d_does_not_stop_owner_commands(self):
        prompter = Prompter(self.terminal.input, self.terminal.output, timeout=5)
        lines = []
        with term.hidden_input(self.terminal.input):
            self.terminal.type("\x04\ng\n")
            for _ in range(2):
                self.assertTrue(prompter.idle_command(lines.append, timeout=5))
        self.assertEqual(lines[-1], "g")


class LockedBrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Creating and opening a database takes seconds; tests only read it.
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.source = Path(directory.name) / "fake.kdbx"
        make(cls.source, _PASSWORD)
        cls.vault = Vault.open(cls.source, _PASSWORD)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.log = Path(directory.name) / "log.jsonl"
        self.database = Path(directory.name) / "fake.kdbx"
        shutil.copyfile(self.source, self.database)
        _without_pause(self)
        read_fd, self.write_fd = os.pipe()
        self.addCleanup(os.close, self.write_fd)
        self.input = os.fdopen(read_fd, "rb", buffering=0)
        self.addCleanup(self.input.close)
        self.output = io.StringIO()
        self.prompter = Prompter(self.input, self.output, timeout=20, pin=Pin(_PIN))
        self.grants = Grants()
        self.runs = []
        self.audit = Audit(self.log)
        self.broker = broker.Broker(
            self.vault,
            prompter=self.prompter,
            grants=self.grants,
            audit=self.audit,
            runner=self._runner,
        )
        self.request = {
            "op": "run",
            "why": "pin test",
            "env": {"TOKEN": "porkbun/api-key/password"},
            "argv": ["/bin/true"],
            "cwd": "/tmp",
        }

    def _runner(self, argv, **_kwargs):
        from keepassbro.runner import Result

        self.runs.append(argv)
        return Result(exit=0, stdout=b"", stderr=b"", truncated=False, timed_out=False)

    def _run(self, *lines):
        answers = list(lines)

        def answer(_deadline, **_kwargs):
            return answers.pop(0)

        def choice(_deadline):
            first = answers.pop(0)
            if first[1:]:
                answers.insert(0, first[1:])
            return first[0]

        with patch.object(self.prompter, "_read_answer", answer), patch.object(
            self.prompter, "_read_choice", choice
        ):
            response = self.broker.handle(dict(self.request), os.getpid(), [])
            self.broker.delivered(True)
        self.assertEqual(answers, [])
        return response

    def _records(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def _lock(self):
        for _ in range(3):
            self.assertEqual(self._run("y", "typo-55", "h0000", "aaaa")["error"], "denied")
        self.assertTrue(self.prompter.locked)

    def _console(self):
        return Console(
            self.prompter,
            self.grants,
            self.log,
            self.output,
            verify_password=cli._password_checker(self.database.read_bytes()),
            audit=self.audit,
        )

    def _type_password(self, password):
        with patch.object(
            self.prompter, "_read_answer", lambda _deadline, **_kwargs: password
        ):
            self._console().handle("u")

    def test_bad_pin_is_denied_and_recorded_without_the_typed_text(self):
        self.assertEqual(self._run("y", "typo-55", "h0000", "aaaa")["error"], "denied")

        (record,) = self._records()
        self.assertEqual(record["decision"], "deny")
        self.assertIs(record["bad_pin"], True)
        self.assertEqual(self.runs, [])
        for text in (self.log.read_text(), self.output.getvalue()):
            self.assertNotIn("typo-55", text)
            self.assertNotIn("h0000", text)

    def test_locked_run_is_denied_without_question_even_with_a_grant(self):
        self.assertEqual(self._run("m" + _PIN)["decision"], "grant")
        self.assertEqual(self._run()["decision"], "grant")
        granted = dict(self.request)
        self.request["why"] = "other command"
        self.request["argv"] = ["/bin/false"]
        self._lock()
        self.assertEqual(self._records()[-1]["event"], "approvals_locked")
        questions = self.output.getvalue().count(DECISION_TEXT)

        self.request = granted
        self.assertEqual(self._run()["error"], "denied")

        self.assertEqual(len(self.runs), 2)
        self.assertEqual(self.output.getvalue().count(DECISION_TEXT), questions)
        self.assertIs(self._records()[-1]["locked"], True)
        self.assertEqual(self._records()[-1]["decision"], "deny")
        self.assertIn("type u to unlock", self.output.getvalue())

        self._type_password(_PASSWORD)
        self.assertEqual(self._run()["decision"], "grant")
        self.assertEqual(len(self.runs), 3)

    def test_lock_between_approval_and_start_stops_the_command(self):
        self._run("m" + _PIN)
        notify = self.prompter.notify_granted

        def lock_after_check(request):
            notify(request)
            self.prompter._locked = True

        with patch.object(self.prompter, "notify_granted", lock_after_check):
            self.assertEqual(self._run()["error"], "denied")
        self.assertEqual(len(self.runs), 1)
        self.assertIs(self._records()[-1]["locked"], True)

    def test_unlock_needs_the_master_password(self):
        self._lock()
        self._type_password("wrong-guess-77")
        self.assertTrue(self.prompter.locked)
        self.assertIn("Wrong master password", self.output.getvalue())
        self._type_password(None)
        self.assertTrue(self.prompter.locked)
        self.assertIn("No password entered", self.output.getvalue())

        self._type_password(_PASSWORD)
        self.assertFalse(self.prompter.locked)
        self.assertIn("Unlocked.", self.output.getvalue())
        self.assertEqual(self._run("y" + _PIN)["decision"], "once")
        events = [record.get("event") for record in self._records()]
        self.assertEqual(events.count("unlock_failed"), 1)
        self.assertEqual(events.count("unlock"), 1)
        for text in (self.log.read_text(), self.output.getvalue()):
            self.assertNotIn("wrong-guess-77", text)
            self.assertNotIn(_PASSWORD, text)

    def test_unlock_failure_to_open_the_database_keeps_the_lock(self):
        self._lock()
        with patch("keepassbro.vault.open_vault", side_effect=OSError):
            self._type_password(_PASSWORD)
        self.assertTrue(self.prompter.locked)
        self.assertIn("could not be checked", self.output.getvalue())

    def test_unlock_without_a_lock_asks_nothing(self):
        self._console().handle("u")
        self.assertEqual(self.output.getvalue(), "> u\nNot locked.\n")

    def test_long_master_password_is_read_whole(self):
        password = "p" * 300
        timer = threading.Timer(0.2, os.write, (self.write_fd, password.encode() + b"\n"))
        timer.start()
        self.addCleanup(timer.join)
        self.assertEqual(self.prompter.read_hidden("Password: ", 10), password)


class ChoosePinTests(unittest.TestCase):
    def _choose(self, *typed):
        stderr = io.StringIO()
        with patch("keepassbro.cli.getpass", side_effect=typed), patch("sys.stderr", stderr):
            try:
                return cli._choose_pin(), stderr.getvalue()
            except RuntimeError as error:
                return error, stderr.getvalue()

    def test_pin_is_asked_twice(self):
        pin, _output = self._choose(_PIN, _PIN)
        self.assertTrue(pin.matches(_PIN))

    def test_bad_and_mismatched_pins_are_asked_again_and_not_shown(self):
        undecodable = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        pin, output = self._choose("a b", _PIN, "Other-1", _PIN, _PIN)
        self.assertTrue(pin.matches(_PIN))
        self.assertIn("PINs do not match", output)
        self.assertIn("PIN must be 4-32", output)
        for typed in ("a b", _PIN, "Other-1"):
            self.assertNotIn(typed, output)
        error, output = self._choose(undecodable, _PIN, undecodable, _PIN, "пин-код")
        self.assertIsInstance(error, RuntimeError)
        self.assertNotIn("0xff", str(error) + output)

    def test_three_failures_stop_the_agent(self):
        error, _output = self._choose("abc", "abc", "abc")
        self.assertIsInstance(error, RuntimeError)
        self.assertEqual(str(error), "PIN not set")

if __name__ == "__main__":
    unittest.main()
