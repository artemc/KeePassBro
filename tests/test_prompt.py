import io
import os
import pwd
import select
import shlex
import termios
import threading
import time
import unicodedata
import unittest
from unittest.mock import patch

from keepassbro import term
from keepassbro import prompt
from keepassbro.prompt import DECISION_TEXT, Pin, Prompter, count_entries, valid_pin


_PIN_TEXT = "Fake-PIN-7391"
_PIN = Pin(_PIN_TEXT)
_ONCE = f"y{_PIN_TEXT}\n"
_GRANT = f"m{_PIN_TEXT}\n"


class _PromptOutput(io.StringIO):
    """Pipe answers only after the corresponding prompt has been flushed."""

    _PROMPT_MARKER = DECISION_TEXT

    def __init__(self, write_fd):
        super().__init__()
        self.write_fd = write_fd
        self.responses = []
        self.question_count = 0
        self.answer_prompt_count = 0
        self.events = []

    def write(self, value):
        result = super().write(value)
        self.question_count += value.count(self._PROMPT_MARKER)
        if self._PROMPT_MARKER in value:
            self.answer_prompt_count += value.count(self._PROMPT_MARKER)
            self.events.append("question_written")
        self.answer_prompt_count += value.count("Wrong PIN (")
        return result

    def flush(self):
        result = super().flush()
        self.events.append("output_flushed")
        return result


def _columns(text):
    width = 0
    for char in text:
        category = unicodedata.category(char)
        if category in {"Mn", "Me", "Cf"}:
            continue
        width += 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1
    return width


def _screen_rows(text, width):
    rows = []
    for physical_line in text.split("\n"):
        row = []
        row_width = 0
        for char in physical_line:
            char_width = _columns(char)
            if char_width and row_width + char_width > width:
                rows.append("".join(row))
                row = []
                row_width = 0
            row.append(char)
            row_width += char_width
        rows.append("".join(row))
    return rows


def _conservative_columns(text):
    return sum(2 if ord(char) > 0x7f else 1 for char in text)


class PrompterTests(unittest.TestCase):
    def setUp(self):
        self.read_fd, self.write_fd = os.pipe()
        self.input = os.fdopen(self.read_fd, "rb", buffering=0)
        self.output = _PromptOutput(self.write_fd)
        self.request = {
            "pid": 4321,
            "parent_cmdline": ["python3", "agent script.py"],
            "cwd": "/tmp/work",
            "exe": "/usr/bin/renew",
            "why": "renew the domain",
            "env": {"PORKBUN_KEY": "porkbun/api-key/password"},
            "argv": ["./renew domain.sh", "--check"],
        }

    def tearDown(self):
        self.input.close()
        os.close(self.write_fd)

    def _answer(self, text):
        os.write(self.write_fd, text.encode("utf-8"))

    def _answer_when_reading(self):
        real_select = select.select
        responded_prompt_count = 0

        def select_with_queued_answer(readers, writers, errors, timeout=None):
            nonlocal responded_prompt_count
            if (
                timeout is not None
                and timeout > 0
                and responded_prompt_count < self.output.answer_prompt_count
                and self.output.responses
            ):
                self._answer(self.output.responses.pop(0))
                responded_prompt_count += 1
            return real_select(readers, writers, errors, timeout)

        return patch(
            "keepassbro.prompt.select.select", side_effect=select_with_queued_answer
        )

    def test_choices_map_to_decisions(self):
        self.output.responses = ["n\n", _ONCE, _GRANT]

        with self._answer_when_reading():
            for expected in ("deny", "once", "grant"):
                with self.subTest(expected=expected):
                    self.assertEqual(
                        Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(self.request),
                        expected,
                    )

    def test_invalid_answer_reprompts_until_valid(self):
        self.output.responses = ["other\n" + _ONCE]

        with self._answer_when_reading():
            self.assertEqual(
                Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(self.request), "once"
            )
        self.assertIn("Press one of the keys.\n  > ", self.output.getvalue())

    def test_age_of_a_script_names_its_unit(self):
        for seconds, text in ((5, "5 s"), (300, "5 min"), (18000, "5 h"), (432000, "5 d")):
            self.assertEqual(prompt._age_text(seconds), text)

    def test_timeout_denies_with_message(self):
        started = time.monotonic()

        result = Prompter(self.input, self.output, pin=_PIN, timeout=0.02).ask(self.request)

        self.assertEqual(result, "timeout")
        self.assertLess(time.monotonic() - started, 1)
        self.assertRegex(self.output.getvalue(), r"No answer - denied  \d\d:\d\d\n\Z")

    def test_late_input_is_flushed_before_next_request(self):
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=0.02)

        self.assertEqual(prompter.ask(self.request), "timeout")
        self._answer(_ONCE)
        self.assertEqual(prompter.ask(self.request), "timeout")

        output = self.output.getvalue()
        self.assertEqual(output.count(DECISION_TEXT), 2)
        self.assertEqual(output.count("No answer - denied  "), 2)

    def test_input_available_after_deadline_is_denied(self):
        monotonic_values = iter((10.0, 130.1))

        def monotonic():
            return next(monotonic_values, 130.1)

        def seed_input(fd, queue):
            self._answer(_ONCE)

        with patch("keepassbro.prompt.os.isatty", return_value=True), patch(
            "keepassbro.prompt.termios.tcflush", side_effect=seed_input
        ), patch("keepassbro.prompt.time.monotonic", side_effect=monotonic):
            result = Prompter(self.input, self.output, pin=_PIN, timeout=120).ask(self.request)

        self.assertEqual(result, "timeout")
        self.assertIn("No answer - denied  ", self.output.getvalue())

    def test_tty_input_is_flushed_after_question_is_written(self):
        self.output.responses = ["n\n"]

        def flush_input(fd, queue):
            self.output.events.append("input_flushed")

        with self._answer_when_reading(), patch(
            "keepassbro.prompt.os.isatty", return_value=True
        ), patch(
            "keepassbro.prompt.termios.tcflush", side_effect=flush_input
        ) as tcflush:
            result = Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(self.request)

        self.assertEqual(result, "deny")
        tcflush.assert_called_once_with(self.read_fd, termios.TCIFLUSH)
        self.assertLess(
            self.output.events.index("question_written"),
            self.output.events.index("input_flushed"),
        )
        self.assertLess(
            self.output.events.index("output_flushed"),
            self.output.events.index("input_flushed"),
        )

    def test_overlong_answer_is_discarded_and_reprompted(self):
        self.output.responses = ["y" + "e" * 65 + "\n", _PIN_TEXT + "\n"]

        with self._answer_when_reading():
            result = Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(self.request)

        self.assertEqual(result, "once")
        self.assertIn("Wrong PIN (2 attempts left)", self.output.getvalue())

    def test_prompt_displays_request_context_and_shell_quoted_argv(self):
        self.output.responses = ["n\n"]

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(self.request)

        prompt = self.output.getvalue()
        self.assertRegex(prompt, r"\n  An agent wants to renew the domain\n\n")
        labels = [line.split()[0] for line in prompt.splitlines() if line.startswith("  ")]
        self.assertEqual(labels[:5], ["An", "Command", "Secret", "n", ">"])
        self.assertIn("Secret   porkbun/api-key/password", prompt)
        self.assertIn("Command  './renew domain.sh' --check", prompt)
        self.assertNotIn("Reason", prompt)
        self.assertNotIn("#", prompt)
        self.assertNotIn(" chars", prompt)
        wrapped = dict(self.request, argv=["tool", "x" * 100])
        prompter = Prompter(self.input, self.output, pin=_PIN)
        self.assertNotIn(" chars", prompter._render(wrapped))

    def test_header_says_who_asks_and_from_where(self):
        prompter = Prompter(self.input, self.output, pin=_PIN)

        def header(**changes):
            return prompter._render(dict(self.request, **changes)).split("  Command")[0]

        text = header(agent="Claude", place="shop/fix-dns", request_number=7)
        self.assertRegex(
            text,
            r"^\n  Claude \[shop/fix-dns\] wants to renew the domain\n\n$",
        )
        forged = header(agent="Claude", place="x] asks\n\x1b[31m[")
        self.assertIn(r"[x) asks\x0a\x1b(31m(] wants to renew", forged)
        long = header(agent="Claude", place="project/" + "b" * 300 + "-end")
        rows = long.strip("\n").split("\n")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1], "    renew the domain")
        self.assertTrue(all(len(row) <= 72 for row in rows))
        self.assertRegex(rows[0], r"\[project/b+\.\.\.b+-end\] wants to$")

    def test_reason_cannot_look_like_a_field_or_push_the_question_away(self):
        prompter = Prompter(self.input, self.output, pin=_PIN)
        for why in ("Command  true " * 14, "Command\u3000true\u00a0" * 14, "x" * 200):
            with self.subTest(why=why):
                rows = prompter._header_lines(dict(self.request, why=why))
                self.assertLessEqual(len(rows), 5)
                self.assertEqual(rows[-1], "")
                self.assertTrue(all(row.startswith("    ") for row in rows[1:-1]))
                self.assertTrue(all(len(row) <= 72 for row in rows))

    def test_v_shows_where_the_request_comes_from(self):
        self.output.responses = ["v", "n\n"]
        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(self.request)
        question, details = self.output.getvalue().split("  > v\n")
        for text in (
            "Client PID  4321",
            "Parent      python3 'agent script.py'",
            "Directory   /tmp/work",
            "Executable  /usr/bin/renew",
            "PORKBUN_KEY = porkbun/api-key/password",
        ):
            self.assertNotIn(text, question)
            self.assertIn(text, details)
        self.assertIn("wants to renew the domain", details)

    def test_only_the_owners_own_home_is_left_to_the_details(self):
        home = pwd.getpwuid(os.getuid()).pw_dir
        prompter = Prompter(self.input, self.output, pin=_PIN)
        for value, root, shown in (
            (home, False, False),
            (home, True, True),
            ("/tmp/other", False, True),
        ):
            with self.subTest(value=value, root=root):
                request = dict(self.request, pass_env={"HOME": value}, root=root)
                self.assertEqual("HOME=" in prompter._render(request), shown)
                self.assertIn("HOME=", prompter._render_details(request))

    def test_long_details_cannot_push_the_secrets_and_the_command_away(self):
        request = dict(
            self.request,
            root=True,
            why="r" * 5000,
            pass_env={f"REGION_{index}": "v" * 500 for index in range(8)},
        )
        prompter = Prompter(self.input, self.output, pin=_PIN)
        with patch(
            "keepassbro.prompt.shutil.get_terminal_size",
            return_value=os.terminal_size((80, 24)),
        ):
            rows = prompter._render(request).splitlines()
        visible = "\n".join(rows[-23:])
        for text in ("RUNS AS ROOT", "porkbun/api-key/password", "'./renew domain.sh' --check"):
            self.assertIn(text, visible)
        self.assertEqual(sum("rrrr" in row for row in rows), 3)

    def test_prompt_displays_explicit_environment_values(self):
        self.output.responses = ["n\n"]
        request = dict(
            self.request,
            pass_env={"HOME": "/home/client", "API_REGION": "east\x1b[31m"},
        )

        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        prompter._color = True
        with self._answer_when_reading():
            prompter.ask(request)

        prompt = self.output.getvalue()
        self.assertIn("\x1b[33m!\x1b[0m HOME=/home/client", prompt)
        self.assertIn(r"API_REGION=east\x1b[31m", prompt)
        self.assertNotIn("east" + "\x1b[31m", prompt)

    def test_long_explicit_environment_value_wraps_under_value_column(self):
        self.output.responses = ["n\n"]
        request = dict(self.request, pass_env={"API_REGION": "x" * 150})

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        lines = self.output.getvalue().splitlines()
        continuation = [
            line for line in lines if line.startswith(" " * 11) and line.strip()
        ]
        self.assertTrue(continuation)
        self.assertTrue(all(set(line.strip()) == {"x"} for line in continuation))

    def test_only_first_explicit_environment_line_has_a_label(self):
        self.output.responses = ["n\n"]
        request = dict(
            self.request,
            pass_env={"HOME": "/home/client", "API_REGION": "east"},
        )

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        lines = self.output.getvalue().splitlines()
        env_lines = [line for line in lines if "HOME=/home/client" in line or "API_REGION=east" in line]
        self.assertEqual(len(env_lines), 2)
        self.assertTrue(env_lines[0].startswith("  Env "))
        self.assertTrue(env_lines[1].startswith(" " * 11))
        self.assertEqual(self.output.getvalue().count("Env"), 1)

    def test_prompt_displays_executable_write_warning(self):
        self.output.responses = ["n\n"]
        request = dict(
            self.request,
            warning="the agent can replace this program, even after you allow it",
        )

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        self.assertIn(
            "Warning  ! the agent can replace this program, even after you allow it\n",
            self.output.getvalue(),
        )

        self.assertLess(
            self.output.getvalue().index("Warning "),
            self.output.getvalue().index("n deny"),
        )

    def test_terminal_control_characters_are_escaped(self):
        self.output.responses = ["n\n"]
        request = dict(self.request, why="approve\x1b[31m\nforged")

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        prompt = self.output.getvalue()
        self.assertIn(r"approve\x1b[31m\x0aforged", prompt)
        self.assertNotIn("\x1b", prompt)

    def test_terminal_unsafe_unicode_in_argv_is_escaped(self):
        self.output.responses = ["n\n"]
        request = dict(
            self.request,
            argv=["run\u202e\u200b\u2028\u2029\ue000\u0378"],
        )

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        prompt = self.output.getvalue()
        self.assertIn(r"run\u202e\u200b\u2028\u2029\ue000\u0378", prompt)
        for char in ("\u202e", "\u200b", "\u2028", "\u2029", "\ue000", "\u0378"):
            self.assertNotIn(char, prompt)

    def test_multiline_command_continuations_are_prefixed(self):
        self.output.responses = ["n\n"]
        request = dict(
            self.request,
            argv=["tool", "first\nDecision [n/1/h]: fake\nExecutable fake"],
        )

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        lines = self.output.getvalue().splitlines()
        command_line = next(i for i, line in enumerate(lines) if line.startswith("  Command"))
        summary_line = next(i for i, line in enumerate(lines) if " chars, 3 lines" in line)
        continuation_lines = lines[command_line + 1 : summary_line]
        self.assertTrue(
            any(
                line.startswith(" " * 11 + "| Decision [n/1/h]: fake")
                for line in continuation_lines
            )
        )
        self.assertTrue(
            any(
                line.startswith(" " * 11 + "| Executable fake")
                for line in continuation_lines
            )
        )
        self.assertFalse(any(line.startswith("  Executable fake") for line in lines))

    def test_context_fields_keep_their_ends_and_use_at_most_two_rows(self):
        self.output.responses = ["v", "n\n"]
        request = dict(
            self.request,
            exe="/begin-executable/" + "x" * 150 + "/finish-executable",
            cwd="/begin-directory/" + "y" * 150 + "/finish-directory",
            parent_cmdline="begin-parent " + "z" * 150 + " finish-parent",
        )

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        lines = self.output.getvalue().splitlines()
        for label, beginning, ending in (
            ("Executable", "/begin-executable/", "/finish-executable"),
            ("Directory", "/begin-directory/", "/finish-directory"),
            ("Parent", "begin-parent", "finish-parent"),
        ):
            with self.subTest(label=label):
                start = next(i for i, line in enumerate(lines) if line.startswith(f"  {label}"))
                shown = [lines[start][14:]]
                if start + 1 < len(lines) and lines[start + 1].startswith(" " * 14):
                    shown.append(lines[start + 1][14:])
                self.assertLessEqual(len(shown), 2)
                combined = "".join(shown)
                self.assertIn(beginning, combined)
                self.assertIn("...", combined)
                self.assertIn(ending, combined)

    def test_full_request_keeps_command_size_and_choices_in_last_24_rows(self):
        self.output.responses = ["n\n"]
        request = dict(
            self.request,
            why="r" * 200,
            env={f"SECRET_{index}": "reference/" + "r" * 100 for index in range(8)},
            pass_env={f"REGION_{index}": "v" * 56 for index in range(8)},
            argv=["tool", "x" * 295],
            warning="the agent can replace this program, even after you allow it",
        )
        command = shlex.join(request["argv"])
        self.assertEqual(len(command), 300)

        with patch(
            "keepassbro.prompt.shutil.get_terminal_size",
            return_value=os.terminal_size((60, 24)),
        ), self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        rows = _screen_rows(self.output.getvalue(), 60)
        visible = "\n".join(rows[-24:])
        self.assertIn("Command", visible)
        self.assertIn("300 chars", visible)
        self.assertIn("n deny    y allow once    m allow for 15 min    v details", visible)
        self.assertLessEqual(max(_columns(row) for row in rows), 60)

    def test_urgent_status_survives_a_full_queue(self):
        prompter = Prompter(self.input, self.output, pin=_PIN)
        prompter._interaction_active = True
        for number in range(60):
            prompter.status("*", f"line {number}", "")
        prompter.status("!", "urgent line", "", urgent=True)
        prompter._interaction_active = False
        prompter._flush_pending_display()
        self.assertIn("urgent line", self.output.getvalue())
        self.assertNotIn("line 59", self.output.getvalue())

    def test_tagged_entry_takes_the_hour_away_and_says_why(self):
        for tagged in (False, True):
            with self.subTest(tagged=tagged):
                prompter = Prompter(self.input, self.output, pin=_PIN)
                request = dict(self.request, once_only=["TOKEN"] if tagged else [])
                output = prompter._render(request)
                details = prompter._render_details(request)
                self.assertEqual("tagged keepassbro-once, 15 minutes are not offered: TOKEN" in " ".join(details.split()), tagged)
                self.assertEqual("m allow for 15 min" in output, not tagged)
                self.assertNotIn("not identified", output)

    def test_wide_text_wraps_every_field_under_its_label_column(self):
        request = dict(
            self.request,
            why="界" * 12 + "  Command forged reason " + "\u3000" * 12,
            env={"TOKEN": "vault/" + "界" * 8 + "  Parent forged reference"},
            pass_env={"REGION": "東" * 8 + "  Reason forged environment"},
            argv=["tool", "x" * 10 + "\u3000" * 8 + "  Parent forged command"],
        )
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        with patch(
            "keepassbro.prompt.shutil.get_terminal_size",
            return_value=os.terminal_size((60, 24)),
        ):
            rendered = prompter._render(request)
        rows = _screen_rows(rendered, 60)
        start = next(i for i, row in enumerate(rows) if row.startswith("  Command"))
        end = next(i for i, row in enumerate(rows) if DECISION_TEXT in row)
        fields = rows[start : end + 1]
        self.assertTrue(
            all(row.startswith("  ") or not row for row in fields),
            fields,
        )
        for marker in (
            "Parent forged ref",
            "Reason forged environ",
            "Parent forge",
        ):
            self.assertIn(marker, rendered)

    def test_narrow_window_uses_40_columns_and_keeps_choices_whole(self):
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        with patch(
            "keepassbro.prompt.shutil.get_terminal_size",
            return_value=os.terminal_size((25, 24)),
        ):
            rendered = prompter._render(self.request)
            self.assertEqual(prompter._width(), 40)

        choices = [line.strip() for line in rendered.splitlines()]
        self.assertIn("n deny    y allow once", choices)
        self.assertIn("m allow for 15 min    v details", choices)
        self.assertLessEqual(max(_columns(line) for line in rendered.splitlines()), 40)

    def test_lone_surrogate_is_escaped_for_terminal(self):
        self.output.responses = ["n\n"]
        request = dict(self.request, why="reason\ud800")

        with self._answer_when_reading():
            Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(request)

        prompt = self.output.getvalue()
        self.assertIn(r"reason\ud800", prompt)
        self.assertNotIn("\ud800", prompt)

    def test_variation_selectors_are_escaped_and_fields_fit_conservative_rows(self):
        payload = "\u263a\ufe0f" * 23 + "  Decision ok? FAKE"
        request = dict(
            self.request,
            why=payload,
            env={"TOKEN": payload},
            pass_env={"HOME": payload},
            argv=["tool", payload],
        )
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)

        with patch(
            "keepassbro.prompt.shutil.get_terminal_size",
            return_value=os.terminal_size((60, 24)),
        ):
            rendered = prompter._render(request)

        self.assertIn(r"\ufe0f", rendered)
        self.assertEqual(Prompter._char_width("\u263a"), 2)
        rows = rendered.splitlines()
        for label in ("Secret", "Env", "Command"):
            with self.subTest(label=label):
                start = next(
                    index
                    for index, row in enumerate(rows)
                    if row.startswith("  " + label.ljust(8) + " ")
                )
                field_rows = [rows[start]]
                for row in rows[start + 1 :]:
                    if row.startswith(" " * 11):
                        field_rows.append(row)
                    else:
                        break
                self.assertTrue(
                    all(_conservative_columns(row) <= 60 for row in field_rows)
                )
                self.assertTrue(
                    all(row.startswith(" " * 11) for row in field_rows[1:])
                )

    def test_concurrent_requests_are_serialized_in_prompt_order(self):
        self.output.responses = [_ONCE, _GRANT]
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        results = []
        first = threading.Thread(target=lambda: results.append(prompter.ask(self.request)))
        second_request = dict(self.request, pid=9876)
        second = threading.Thread(
            target=lambda: results.append(prompter.ask(second_request))
        )

        with self._answer_when_reading():
            first.start()
            second.start()
            first.join(timeout=2)
            second.join(timeout=2)

        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertCountEqual(results, ["once", "grant"])
        prompt = self.output.getvalue()
        self.assertEqual(prompt.count(DECISION_TEXT), 2)
        self.assertEqual(prompt.count("wants to renew the domain"), 2)
        first_decision = prompt.index(DECISION_TEXT)
        second_header = prompt.index("wants to", first_decision + 1)
        self.assertGreater(second_header, first_decision)

    def test_first_request_lines_do_not_enter_second_open_question(self):
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=10)
        results = []
        second = threading.Thread(
            target=lambda: results.append(
                prompter.ask(dict(self.request, request_number=2))
            )
        )
        second.start()
        deadline = time.monotonic() + 5
        while self.output.question_count < 1 and time.monotonic() < deadline:
            time.sleep(0.001)
        self.assertEqual(self.output.question_count, 1)

        prompter.status("•", "#1 first command finished", "2")
        prompter.idle(1)
        self._answer(_ONCE)
        second.join(timeout=10)

        self.assertFalse(second.is_alive())
        output = self.output.getvalue()
        second_header = output.index("wants to")
        second_decision = output.index(DECISION_TEXT, second_header)
        second_outcome = output.index("\u2713 Allowed once")
        first_status = output.index("\u2022 first command finished")
        self.assertNotIn(
            "first command finished", output[second_header:second_outcome]
        )
        self.assertLess(second_decision, second_outcome)
        self.assertLess(second_outcome, first_status)

    def test_outcome_line_is_written_after_each_decision(self):
        for answer, text in (
            ("n\n", "\u2717 Denied"),
            (_ONCE, "\u2713 Allowed once"),
            (_GRANT, "\u2713 Allowed for 15 minutes"),
        ):
            with self.subTest(answer=answer):
                self.output.responses = [answer]
                with self._answer_when_reading():
                    Prompter(self.input, self.output, pin=_PIN, timeout=1).ask(self.request)
                mark, message = text.split(" ", 1)
                self.assertRegex(
                    self.output.getvalue(), rf"\n  {mark} {message}  \d\d:\d\d\n\Z"
                )

    def test_one_entry_is_not_plural(self):
        self.assertEqual([count_entries(n) for n in (0, 1, 2)], ["0 entries", "1 entry", "2 entries"])

    def test_late_line_names_its_request_by_time(self):
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        prompter._asked = {1: "17:51", 2: "17:53"}
        prompter.status("\u2713", "#2 finished", "2")
        prompter.status("\u2713", "#1 finished", "2")
        prompter.status("\u2713", "#9 finished", "2")
        self.assertEqual(
            self.output.getvalue(),
            "  \u2713 finished\n  17:51 \u2713 finished\n  \u2713 finished\n",
        )

    def test_color_is_used_only_for_terminals_without_no_color(self):
        master, slave = os.openpty()
        try:
            with open(slave, "w", closefd=False) as tty:
                with patch.dict(os.environ, {"TERM": "xterm"}, clear=False):
                    os.environ.pop("NO_COLOR", None)
                    self.assertTrue(Prompter._use_color(tty))
                with patch.dict(os.environ, {"NO_COLOR": "1"}):
                    self.assertFalse(Prompter._use_color(tty))
                with patch.dict(os.environ, {"TERM": "dumb"}):
                    os.environ.pop("NO_COLOR", None)
                    self.assertFalse(Prompter._use_color(tty))
        finally:
            os.close(master)
            os.close(slave)
        self.assertFalse(Prompter._use_color(self.output))

    def test_colored_prompt_still_escapes_untrusted_text(self):
        self.output.responses = ["n\n"]
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        prompter._color = True
        request = dict(self.request, why="approve\x1b[31m")

        with self._answer_when_reading():
            prompter.ask(request)

        prompt = self.output.getvalue()
        self.assertIn("wants to approve\\x1b[31m\n", prompt)
        self.assertIn("  \x1b[31m\u2717\x1b[0m Denied", prompt)
        self.assertNotIn("\x1b[1", prompt)

    def test_granted_run_is_shown_as_one_line(self):
        request = dict(self.request, request_number=7, argv=["run\x1b[31m"])
        Prompter(self.input, self.output, pin=_PIN, timeout=1).notify_granted(request)

        output = self.output.getvalue()
        self.assertRegex(
            output,
            r"^  \d{2}:\d{2}:\d{2} auto-allowed \(15 min grant\) "
            r"\[PORKBUN_KEY\]: 'run\\x1b\[31m'\n$",
        )
        self.assertNotIn("Decision", output)

    def test_granted_run_lists_secret_and_explicit_environment_names(self):
        request = dict(
            self.request,
            pass_env={"HOME": "/home/client", "API_REGION": "east"},
        )
        Prompter(self.input, self.output, pin=_PIN, timeout=1).notify_granted(request)

        output = self.output.getvalue()
        self.assertIn("[PORKBUN_KEY, HOME, API_REGION]", output)
        self.assertNotIn("/home/client", output)
        self.assertNotIn("east", output)

    def test_idle_closes_block_without_indent(self):
        Prompter(self.input, self.output, pin=_PIN, timeout=1).idle()

        self.assertRegex(
            self.output.getvalue(),
            r"^\u2500+\n\u2022 Waiting for requests\. Type \? for commands",
        )

    def test_long_parent_is_shortened_to_two_lines(self):
        self.output.responses = ["v", "n\n"]
        request = dict(self.request, parent_cmdline="bash -c " + "x" * 300)
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)

        with self._answer_when_reading():
            prompter.ask(request)

        lines = self.output.getvalue().splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith("  Parent"))
        self.assertLessEqual(len(lines[start]), 72)
        self.assertLessEqual(len(lines[start + 1]), 72)
        self.assertIn("...", lines[start] + lines[start + 1])
        self.assertTrue(lines[start].startswith("  Parent"))
        self.assertIn("x", lines[start + 1])

    def test_long_value_wraps_under_value_column(self):
        self.output.responses = ["n\n"]
        request = dict(self.request, argv=["w" * 100])
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)

        with self._answer_when_reading():
            prompter.ask(request)

        lines = self.output.getvalue().splitlines()
        start = next(i for i, line in enumerate(lines) if "Command" in line)
        self.assertTrue(lines[start + 1].startswith(" " * 11 + "w"))
        self.assertTrue(all(len(line) <= 72 for line in lines))

    def test_status_is_one_escaped_line(self):
        Prompter(self.input, self.output, pin=_PIN, timeout=1).status(
            "\u2713", "done\x1b[31m", "1;32"
        )

        self.assertEqual(self.output.getvalue(), "  \u2713 done\\x1b[31m\n")

    def test_status_and_idle_do_not_show_the_request_number(self):
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        prompter.status("\u2713", "#12 command finished", "1;32")
        prompter.idle(12)

        lines = self.output.getvalue().splitlines()
        self.assertEqual(lines[0], "  \u2713 command finished")
        self.assertRegex(lines[2], r"^\u2022 Waiting for requests")
        self.assertFalse(lines[2].startswith("#"))

    def test_limited_rejections_coalesce_and_keep_pending_queue_small(self):
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        prompter._interaction_active = True

        with patch("keepassbro.prompt._REJECTION_STATUS_SECONDS", 3600):
            for request_number in range(1, 2001):
                prompter.rejected(
                    request_number,
                    "command exceeds the 1000-character limit; move the command to a file",
                )

        self.assertLessEqual(len(prompter._pending_display), 50)
        self.assertEqual(
            sum(event[0] == "rejection_summary" for event in prompter._pending_display),
            1,
        )
        prompter._interaction_active = False
        prompter._flush_pending_display()

        output = self.output.getvalue()
        self.assertLessEqual(len(output.splitlines()), 60)
        self.assertEqual(output.count("requests rejected (see log)"), 1)
        self.assertIn(
            "  ! 1999 requests rejected (see log)", output
        )
        self.assertEqual(output.count("Waiting for requests."), 1)
        self.assertEqual(prompter._pending_display, [])

    def test_pending_display_overflow_is_one_summary_line(self):
        prompter = Prompter(self.input, self.output, pin=_PIN, timeout=1)
        prompter._interaction_active = True
        for request_number in range(100):
            prompter.status("•", f"#1 status {request_number}", "2")

        self.assertEqual(len(prompter._pending_display), 50)
        self.assertEqual(prompter._pending_display_overflow, 50)
        prompter._interaction_active = False
        prompter._flush_pending_display()

        lines = self.output.getvalue().splitlines()
        self.assertEqual(len(lines), 51)
        self.assertEqual(lines[-1], "  ! 50 more status lines - see log")


if __name__ == "__main__":
    unittest.main()
