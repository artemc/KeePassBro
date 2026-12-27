"""Script files: recognition, display to the owner, grants by content."""

import hashlib
import io
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from keepassbro import broker, script
from keepassbro.prompt import DECISION_TEXT, MAX_SCRIPT_ROWS, Pin, Prompter
from keepassbro.runner import run


_PIN = "Fake-PIN-7391"
_REFERENCE = "service/token/password"


class _Directory(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(os.path.realpath(directory.name))

    def _write(self, name, text, mode=0o600):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)
        return path


class IdentifyTests(_Directory):
    def _identify(self, *argv):
        executable = broker._resolve_executable(argv[0], os.fspath(self.root))
        self.assertIsNotNone(executable, argv)
        return script.identify(argv, executable, os.fspath(self.root))

    def test_script_argument_is_found_behind_known_options(self):
        path = self._write("x.sh", "echo x\n")
        for argv in (
            ("sh", "x.sh"),
            ("bash", "-e", "x.sh", "-c"),
            ("bash", "-euo", "pipefail", "x.sh"),
            ("bash", "-o", "errexit", "+x", "--norc", "x.sh"),
            ("dash", "--", "x.sh"),
            ("python3", "x.sh"),
            ("python3", "-u", "x.sh", "-m"),
            ("python3", "-BuWerror", "x.sh"),
            ("python3", "-W", "error", "-Xutf8", "-X", "dev", os.fspath(path)),
            ("perl", "-w", "x.sh"),
        ):
            with self.subTest(argv=argv):
                if shutil.which(argv[0]) is None:
                    self.skipTest(argv[0])
                found, known = self._identify(*argv)
                self.assertTrue(known)
                self.assertEqual(found.path, os.fspath(path))
                self.assertEqual(
                    found.digest, hashlib.sha256(b"echo x\n").hexdigest()
                )

    def test_code_that_is_not_in_a_known_file_is_unknown(self):
        self._write("x.sh", "echo x\n")
        (self.root / "folder").mkdir()
        os.mkfifo(self.root / "pipe")
        for argv in (
            ("sh", "-c", "echo x"),
            ("bash", "-ec", "echo x", "x.sh"),
            ("bash", "--rcfile", "x.sh", "-i"),
            ("bash", "-l", "x.sh"),
            ("bash", "-s", "x.sh"),
            ("bash",),
            ("bash", "-"),
            ("bash", "-o"),
            ("sh", "missing.sh"),
            ("sh", "folder"),
            ("sh", "pipe"),
            ("sh", "/dev/stdin"),
            ("sh", "/proc/self/cmdline"),
            ("python3", "-c", "pass"),
            ("python3", "-um", "json.tool", "x.sh"),
            ("python3", "-"),
            ("python3", "-i", "x.sh"),
            ("python3", "--unknown", "x.sh"),
            ("perl", "-e", "1"),
            ("perl", "-Mstrict", "x.sh"),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self._identify(*argv), (None, False))

    def test_shebang_script_is_the_executable_and_a_binary_is_no_script(self):
        path = self._write("tool", "#!/bin/sh\nexit 0\n", 0o700)
        found, known = self._identify("./tool", "x")
        self.assertTrue(known)
        self.assertEqual(found.path, os.fspath(path))
        self.assertEqual(found.content, b"#!/bin/sh\nexit 0\n")
        self.assertEqual(self._identify("true"), (None, True))

    def test_symlink_gives_the_target(self):
        path = self._write("real.sh", "echo real\n")
        (self.root / "link.sh").symlink_to(path)
        found, _known = self._identify("sh", "link.sh")
        self.assertEqual(found.path, os.fspath(path))

    def test_interpreter_outside_the_system_directories_gets_no_grant(self):
        path = self._write("x.sh", "echo x\n")
        (self.root / "harmless").symlink_to(shutil.which("bash"))
        (self.root / "bin").symlink_to("/usr/bin")
        for name in ("./harmless", os.fspath(self.root / "bin/bash")):
            found, allowed = self._identify(name, "x.sh")
            self.assertEqual((found.path, allowed), (os.fspath(path), False))
        found, allowed = self._identify("/usr/bin/bash", "x.sh")
        self.assertEqual((found.path, allowed), (os.fspath(path), True))
        self.assertEqual(self._identify("./harmless", "-c", "x"), (None, False))

    def test_login_shell_name_gets_no_grant(self):
        self._write("x.sh", "echo x\n")
        (self.root / "-d").mkdir()
        (self.root / "-d/bash").symlink_to(shutil.which("bash"))
        self.assertFalse(self._identify("-d/bash", "x.sh")[1])

    def test_path_through_proc_or_dev_is_unknown(self):
        self._write("x.sh", "echo x\n")
        (self.root / "link.sh").symlink_to("/proc/self/cwd/x.sh")
        (self.root / "way").symlink_to("/dev")
        opened = os.open(self.root / "x.sh", os.O_RDONLY)
        self.addCleanup(os.close, opened)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.root)
        for name in (
            "/proc/self/cwd/x.sh",
            "/usr/../proc/self/cwd/x.sh",
            "link.sh",
            f"/dev/fd/{opened}",
            f"way/fd/{opened}",
        ):
            with self.subTest(name=name):
                self.assertTrue(os.path.samefile(name, "x.sh"))
                self.assertEqual(self._identify("sh", name), (None, False))

    def test_resolve_agrees_with_realpath(self):
        (self.root / "a/b").mkdir(parents=True)
        path = self._write("a/b/x.sh", "echo x\n")
        (self.root / "up").symlink_to("a/b")
        (self.root / "abs").symlink_to(self.root / "up")
        for name in ("up/x.sh", "abs/../b/./x.sh", "a//b/x.sh"):
            full = os.path.join(self.root, name)
            self.assertEqual(script._resolve(full), os.fspath(path))
            self.assertEqual(script._resolve(full), os.path.realpath(full))
        (self.root / "loop").symlink_to("loop")
        self.assertEqual(self._identify("sh", "loop"), (None, False))

    def test_options_that_load_code_are_unknown(self):
        self._write("x.sh", "echo x\n")
        self._write("inspect", "")
        for family, *arguments in (
            ("python", "-X", "pycache_prefix=evil", "x.sh"),
            ("python", "-Xpycache_prefix=evil", "x.sh"),
            ("node", "inspect", "--require", "./x.sh", "inspect"),
            ("node", "--no-warnings", "inspect", "x.sh"),
            ("node", "-r", "./x.sh", "x.sh"),
            ("node", "link/../x.sh"),
            ("perl", "-p", "x.sh"),
            ("perl", "-wn", "x.sh"),
            ("perl", "-a", "x.sh"),
            ("other", "x.sh"),
        ):
            with self.subTest(arguments=arguments):
                self.assertIsNone(script._script_argument(family, arguments)[0])
        self.assertEqual(
            script._script_argument("node", ["x.js", "inspect"])[0], "x.js"
        )

    def test_interpreter_names(self):
        for name, family in (
            ("/usr/bin/dash", "shell"),
            ("python3.13", "python"),
            ("perl5.40-x86_64-linux-gnu", "perl"),
            ("nodejs", "node"),
            ("ruby3.3", "ruby"),
            ("busybox", "other"),
            ("make", "other"),
            ("mawk", "other"),
            ("makepasswd", None),
            ("true", None),
            ("ssh", None),
            ("shutdown", None),
        ):
            self.assertEqual(script._family(name), family, name)

    def test_hour_needs_a_harmless_shebang_line(self):
        for line, allowed in (
            ("#!/bin/sh", True),
            ("#! /bin/bash -eu", True),
            ("#!/usr/bin/env python3", True),
            ("#!/usr/bin/python3 -u", True),
            ("#!/bin/sh " + os.fspath(self.root / "other.sh"), False),
            ("#!/bin/bash --rcfile", False),
            ("#!/usr/bin/env -S python3 -m evil", False),
            ("#!/usr/bin/env ./evil", False),
            ("#!/usr/bin/env ./bash", False),
            ("#!/usr/bin/perl -w", True),
            ("#!/usr/bin/perl -n", False),
            ("#!/usr/bin/env", False),
            ("#!" + os.fspath(self.root / "sh"), False),
            ("#!sh", False),
            ("#!/usr/bin/perl -Mevil", False),
            ("#!/usr/bin/make -f", False),
            ("#!/bin/sh" + " " * 300, False),
        ):
            with self.subTest(line=line):
                path = self._write("tool", line + "\nexit\n", 0o700)
                found, hour = script.identify(
                    ("./tool",), os.fspath(path), os.fspath(self.root)
                )
                self.assertEqual((found.path, hour), (os.fspath(path), allowed))

    def test_perl_and_ruby_scripts_obey_only_their_own_first_line(self):
        for family, content, allowed in (
            ("perl", b"1;\n", True),
            ("perl", b"#!/usr/bin/perl -w\n1;\n", True),
            ("perl", b"#!/usr/bin/env perl\n1;\n", True),
            ("perl", b"#!./evil\n1;\n", False),
            ("perl", b"#!/bin/sh\n1;\n", False),
            ("perl", b" #!./evil\n1;\n", False),
            ("perl", b":#!./evil\n1;\n", False),
            ("perl", b"\xef\xbb\xbf#!./evil\n1;\n", False),
            ("perl", "#!./evil\n1;\n".encode("utf-16"), False),
            ("perl", b"#!/usr/bin/ruby\n1;\n", False),
            ("ruby", b"p 1\n", True),
            ("ruby", b"#!/usr/bin/ruby -w\np 1\n", True),
            ("ruby", b"#!/usr/bin/ruby -r./evil\np 1\n", False),
            ("ruby", b"#!/bin/sh\n#!ruby -r./evil\np 1\n", False),
            ("ruby", b"x\n#!ruby -r./evil\np 1\n", False),
        ):
            with self.subTest(family=family, content=content):
                (self.root / "x").write_bytes(content)
                for name, expected in ((family, allowed), ("./" + family, False)):
                    # A binary that is no script stands for the interpreter.
                    found, hour = script.identify(
                        (name, "x"), "/bin/true", os.fspath(self.root)
                    )
                    self.assertEqual(found.content, content)
                    self.assertEqual(hour, expected, name)

    def test_python_with_a_passed_home_needs_no_user_site(self):
        self._write("x.py", "pass\n")
        tool = self._write("tool", "#!/usr/bin/python3\npass\n", 0o700)
        for options, allowed in (
            ((), False),
            (("-W", "-s"), False),
            (("-u",), False),
            (("-s",), True),
            (("-uI",), True),
        ):
            argv = ("python3", *options, "x.py")
            for names, expected in ((("HOME",), allowed), (("REGION",), True)):
                hour = script.identify(
                    argv, "/bin/true", os.fspath(self.root), names
                )[1]
                self.assertEqual(hour, expected, (argv, names))
        for names, expected in ((("HOME",), False), ((), True)):
            hour = script.identify(("./tool",), os.fspath(tool), "/", names)[1]
            self.assertEqual(hour, expected)

    @unittest.skipUnless(os.access("/dev/shm", os.W_OK), "needs /dev/shm")
    def test_executable_script_in_dev_shm_is_shown(self):
        with tempfile.TemporaryDirectory(dir="/dev/shm") as directory:
            path = Path(directory) / "tool"
            path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            found, _hour = script.identify(("tool",), os.fspath(path), "/")
            self.assertEqual(found.path, os.fspath(path))

    def test_names_that_configure_an_interpreter_take_the_hour(self):
        self._write("x", "1\n")
        for family, name, allowed in (
            ("ruby", "HOME", False),
            ("ruby", "GEM_SPEC_CACHE", False),
            ("ruby", "GEM_HOST_API_KEY", True),
            ("node", "NODE_REPL_HISTORY", False),
            ("node", "NODE_ENV", True),
            ("node", "NODE_AUTH_TOKEN", True),
            ("perl", "XDG_DATA_HOME", False),
            ("python3", "XDG_DATA_HOME", False),
            ("python3", "HOMEPAGE", True),
            ("bash", "HOME", True),
        ):
            with self.subTest(family=family, name=name):
                hour = script.identify(
                    (family, "x"), "/bin/true", os.fspath(self.root), {name}
                )[1]
                self.assertEqual(hour, allowed)

    def test_unreadable_executable_gets_no_grant(self):
        path = self._write("tool", "#!./evil\n", 0o111)
        self.assertEqual(
            script.identify(("./tool",), os.fspath(path), "/"), (None, False)
        )

    def test_writable_means_file_or_directory_or_owner(self):
        path = self._write("x.sh", "echo x\n", 0o400)
        self.root.chmod(0o500)
        self.addCleanup(self.root.chmod, 0o700)
        info = path.stat()
        self.assertTrue(script.Script(os.fspath(path), b"", info).writable)
        own = os.geteuid()
        foreign = os.stat_result((*info[:4], own + 1, *info[5:]))
        for file, folder, folder_uid, expected in (
            (True, False, own + 1, True),
            (False, True, own + 1, True),
            (False, False, own, True),
            (False, False, own + 1, False),
        ):
            answers = {os.fspath(path): file, os.fspath(self.root): folder}
            folder_info = os.stat_result((*info[:4], folder_uid, *info[5:]))
            with patch.object(
                script.os, "access", lambda name, _mode: answers[name]
            ), patch.object(script.os, "stat", return_value=folder_info):
                found = script.Script(os.fspath(path), b"", foreign)
            self.assertEqual(found.writable, expected)

    def test_too_large_script_is_unknown(self):
        self._write("x.sh", "#!/bin/sh\n" + "#" * 100, 0o700)
        with patch.object(script, "MAX_SCRIPT_BYTES", 50):
            self.assertEqual(self._identify("sh", "x.sh"), (None, False))
            self.assertEqual(self._identify("./x.sh"), (None, False))

    def test_age_does_not_trust_a_modification_time_set_by_a_program(self):
        path = self._write("x.sh", "echo x\n")
        os.utime(path, (0, 0))
        found, _known = self._identify("sh", "x.sh")
        self.assertLess(found.age(), 60)


class _Owner(Prompter):
    """The real prompter with typed lines supplied by the test."""

    def __init__(self, timeout=120):
        self.answers = []
        self.deadlines = []
        self.flushes = 0
        super().__init__(io.StringIO(), io.StringIO(), timeout, Pin(_PIN))

    def _pause_after_previous_question(self):
        pass

    def _flush_pending_input(self):
        self.flushes += 1

    def _read_answer(self, deadline, **_kwargs):
        self.deadlines.append(deadline)
        answer = self.answers.pop(0)
        return answer() if callable(answer) else answer

    def _read_choice(self, deadline):
        answer = self._read_answer(deadline)
        if answer[1:]:
            self.answers.insert(0, answer[1:])
        return answer[0]

    @property
    def screen(self):
        return self.output.getvalue()


class ScriptQuestionTests(_Directory):
    def setUp(self):
        super().setUp()
        self.owner = _Owner()

    def _request(self, text=None, **extra):
        found = None
        if text is not None:
            path = self._write("x.sh", text)
            found, _known = script.identify(
                ("sh", "x.sh"), "/bin/sh", os.fspath(path.parent)
            )
        return {
            "pid": 1,
            "parent_cmdline": ["agent"],
            "cwd": os.fspath(self.root),
            "exe": "/bin/sh",
            "why": "script test",
            "env": {"TOKEN": _REFERENCE},
            "argv": ["sh", "x.sh"],
            "script": found,
            **extra,
        }

    def _ask(self, request, *answers):
        self.owner.answers = list(answers)
        return self.owner.ask(request)

    def test_question_describes_the_script(self):
        request = self._request("echo x\n")
        self.owner._approved_scripts[request["script"].path] = "other"
        self.assertEqual(self._ask(request, "n"), "deny")
        digest = hashlib.sha256(b"echo x\n").hexdigest()
        for text in (
            "Script   ! CHANGED since last allowed\n",
            "v details",
        ):
            self.assertIn(text, self.owner.screen)
        self.assertNotIn("sha256", self.owner.screen)
        self._ask(request, "v", "n")
        for text in (
            "x.sh\n",
            f"7 bytes, sha256 {digest[:12]}, modified 0 s ago",
        ):
            self.assertIn(text, self.owner.screen)
        self.assertIn(" writable by agent\n", self.owner.screen)
        order = [
            self.owner.screen.index(text)
            for text in ("  Command", "  Script", "CHANGED", "  Secret", "  Parent", "bytes")
        ]
        self.assertEqual(order, sorted(order))

    def test_changed_mark_follows_answers_given_while_waiting(self):
        first = self._request("echo a\n")
        second = self._request("echo b\n")  # Read before the first answer.
        self._ask(first, "y" + _PIN)
        self.assertNotIn("CHANGED", self.owner.screen)
        self._ask(second, "n")
        self._ask(second, "y" + _PIN)
        self.assertEqual(self.owner.screen.count("CHANGED"), 2)
        self._ask(second, "n")
        self.assertEqual(self.owner.screen.count("CHANGED"), 2)

    def test_v_shows_the_script_and_the_whole_question_again(self):
        request = self._request("echo one\n\techo two\n")
        self.assertEqual(self._ask(request, "v", "y" + _PIN), "once")
        self.assertIn("  | echo one\n  |     echo two\n  End of script.", self.owner.screen)
        self.assertEqual(self.owner.screen.count("\n" + DECISION_TEXT), 2)
        self.assertEqual(self.owner.flushes, 2)

    def test_v_shows_the_approved_content_not_the_file(self):
        request = self._request("echo first\n")
        self._write("x.sh", "echo second\n")
        self._ask(request, "v", "n")
        self.assertIn("echo first", self.owner.screen)
        self.assertNotIn("echo second", self.owner.screen)

    def test_script_text_cannot_control_the_terminal_or_forge_a_question(self):
        text = "\x1b[2Jx\r\n  > \n" + "\u202e" + "y" * 200 + "\n"
        self._ask(self._request(text), "v", "n")
        shown = self.owner.screen.split("Script text, 3 lines:\n")[1]
        shown = shown.split("  End of script.")[0]
        self.assertNotIn("\x1b", self.owner.screen)
        self.assertNotIn("\r", self.owner.screen)
        self.assertIn(r"\x1b[2Jx\x0d", shown)
        self.assertIn(r"\u202e", shown)
        for row in shown.splitlines():
            self.assertRegex(row, r"\A  [|:] ")
            self.assertLessEqual(len(row), 72)

    def test_long_script_is_marked_as_not_shown_in_full(self):
        for text, shown, total in (
            ("line\n" * (MAX_SCRIPT_ROWS + 1), MAX_SCRIPT_ROWS, MAX_SCRIPT_ROWS + 1),
            ("z" * 100000, 0, 1),
        ):
            with self.subTest(total=total):
                owner = self.owner = _Owner()
                self._ask(self._request(text), "v", "n")
                self.assertIn(
                    f"NOT SHOWN IN FULL: only {shown} of {total} lines fit.",
                    owner.screen,
                )
                rows = [r for r in owner.screen.splitlines() if r[:4] in ("  | ", "  : ")]
                self.assertEqual(len(rows), MAX_SCRIPT_ROWS)
        owner = self.owner = _Owner()
        self._ask(self._request("line\n" * MAX_SCRIPT_ROWS), "v", "n")
        self.assertIn("End of script.", owner.screen)

    def test_v_is_no_attempt_and_does_not_reset_the_count(self):
        request = self._request("echo x\n")
        answers = ("v", "ybad", "v", "ybad", "v", "v", "ybad")
        self.assertEqual(self._ask(request, *answers), "bad_pin")
        self.assertEqual(self.owner._wrong_attempts, 3)

    def test_v_restarts_the_answer_time_three_times_only(self):
        self._ask(self._request("echo x\n"), "v", "v", "v", "v", "v", "n")
        deadlines = self.owner.deadlines
        self.assertEqual(len(set(deadlines)), 4)
        self.assertEqual(deadlines[3], deadlines[5])

    def test_v_without_a_script_shows_where_the_request_comes_from(self):
        self.assertEqual(self._ask(self._request(), "v", "n"), "deny")
        before, after = self.owner.screen.split("  Parent      agent\n")
        self.assertNotIn("Directory", before)
        self.assertIn("  Client PID  1\n  Secrets     TOKEN = ", after)
        self.assertNotIn("Script text", after)
        self.assertEqual(self.owner._wrong_attempts, 0)

    def test_hour_is_refused_when_the_code_is_unknown(self):
        request = self._request(grant_allowed=False)
        self.assertEqual(
            self._ask(request, "m", "y" + _PIN), "once"
        )
        self.assertIn("code cannot be checked, so no 15 minutes", self.owner.screen)
        self._ask(self._request("echo x\n", grant_allowed=False), "n")
        self.assertIn("may run other code, so no 15", self.owner.screen)
        self.assertIn("m is not available here.\n  > ", self.owner.screen)
        self.assertNotIn("m allow for 15 min", self.owner.screen)

    def test_refused_hour_says_nothing_about_the_pin(self):
        request = self._request(grant_allowed=False)
        with patch.object(Pin, "matches") as matches:
            self._ask(request, "m", "m", "y", "m", "n")
        matches.assert_not_called()


class _Vault:
    def asks_every_time(self, _reference):
        return False

    def resolve(self, _reference):
        return "FAKE-secret-value"


class _Audit:
    def __init__(self):
        self.records = []

    def write(self, **record):
        self.records.append(record)


class ScriptBrokerTests(_Directory):
    """Real commands under grants; only the owner's typing is supplied."""

    def setUp(self):
        super().setUp()
        self.owner = _Owner()
        self.audit = _Audit()
        self.broker = broker.Broker(
            _Vault(), prompter=self.owner, audit=self.audit, runner=run
        )

    def _run(self, argv, *answers):
        self.owner.answers = list(answers)
        response = self.broker.handle(
            {
                "op": "run",
                "why": "script test",
                "env": {"TOKEN": _REFERENCE},
                "argv": list(argv),
                "cwd": os.fspath(self.root),
            },
            os.getpid(),
            [],
        )
        self.assertEqual(self.owner.answers, [])
        return response

    def test_changed_body_asks_again_and_says_so(self):
        self._write("x.sh", "exit 0\n")
        argv = ("sh", "x.sh")
        self.assertEqual(self._run(argv, "m" + _PIN)["decision"], "grant")
        self.assertEqual(self._run(argv)["decision"], "grant")
        self.assertNotIn("CHANGED", self.owner.screen)

        self._write("x.sh", "exit 3\n")
        self.assertEqual(self._run(argv, "n")["error"], "denied")
        self.assertEqual(self.owner.screen.count("CHANGED since last allowed"), 1)
        self.assertEqual(self._run(argv, "y" + _PIN)["exit"], 3)
        self.assertEqual(self.owner.screen.count("CHANGED since last allowed"), 2)

        # The first content is the changed one now, but its grant still holds.
        self._write("x.sh", "exit 0\n")
        self.assertEqual(self._run(argv)["decision"], "grant")

    def test_retargeted_symlink_needs_a_new_approval(self):
        first = self._write("a.sh", "exit 0\n")
        second = self._write("b.sh", "exit 0\n")
        link = self.root / "x.sh"
        link.symlink_to(first)
        self.assertEqual(self._run(("sh", "x.sh"), "m" + _PIN)["decision"], "grant")
        link.unlink()
        link.symlink_to(second)
        self.assertEqual(self._run(("sh", "x.sh"), "n")["error"], "denied")

    def test_script_changed_during_the_question_is_not_run(self):
        self._write("x.sh", "touch old\n")

        def replace_then_approve():
            self._write("x.sh", "touch new\n")
            return "y" + _PIN

        response = self._run(("sh", "x.sh"), replace_then_approve)
        self.assertEqual(response["error"], "executable_changed")
        self.assertEqual(sorted(os.listdir(self.root)), ["x.sh"])
        self.assertIs(self.audit.records[-1]["executable_changed"], True)

    def test_script_that_appears_during_the_question_is_not_run(self):
        def create_then_approve():
            self._write("x.sh", "touch new\n")
            return "y" + _PIN

        response = self._run(("sh", "x.sh"), create_then_approve)
        self.assertEqual(response["error"], "executable_changed")
        self.assertEqual(sorted(os.listdir(self.root)), ["x.sh"])

    def test_shebang_that_changes_only_the_permission_is_not_run(self):
        # The same script, but the interpreter may now run other code.
        self._write("x.sh", "touch new\n")
        real = broker.identify
        results = iter((True, False))

        def changing(*arguments):
            return real(*arguments)[0], next(results)

        with patch.object(broker, "identify", changing):
            response = self._run(("sh", "x.sh"), "y" + _PIN)
        self.assertEqual(response["error"], "executable_changed")

    def test_waiting_requests_are_limited(self):
        self.assertEqual(self._run(("true",), "m" + _PIN)["decision"], "grant")
        for _ in range(broker.MAX_WAITING_REQUESTS):
            self.assertTrue(self.broker._waiting.acquire(blocking=False))
        self.assertEqual(self._run(("true",))["decision"], "grant")
        response = self._run(("false",))
        self.assertEqual(response["error"], "busy")
        self.assertIn("too many requests", response["message"])
        self.assertEqual(self.audit.records[-1]["limit"], "waiting_requests")
        self.broker._waiting.release()
        for _ in range(3):
            self.assertEqual(self._run(("false",), "n")["error"], "denied")

    def test_passed_home_takes_the_hour_from_a_python_script(self):
        self._write("x.py", "pass\n")
        request = {
            "op": "run",
            "why": "home",
            "env": {"TOKEN": _REFERENCE},
            "pass_env": {"HOME": os.fspath(self.root)},
            "argv": ["python3", "x.py"],
            "cwd": os.fspath(self.root),
        }
        with_secret = dict(request, env={"HOME": _REFERENCE}, pass_env={})
        for case in (request, with_secret):
            self.owner.answers = ["m", "y" + _PIN]
            response = self.broker.handle(case, os.getpid(), [])
            self.assertEqual(response["decision"], "once")

    def test_inline_code_gets_no_grant_grant(self):
        argv = ("sh", "-c", "exit 0")
        self.assertEqual(self._run(argv, "m", "y" + _PIN)["decision"], "once")
        self.assertEqual(self._run(argv, "n")["error"], "denied")

    def test_audit_has_the_script_path_and_whole_hash(self):
        path = self._write("x.sh", "exit 0\n")
        self._run(("sh", "x.sh"), "y" + _PIN)
        for record in self.audit.records:
            self.assertEqual(record["script"], os.fspath(path))
            self.assertEqual(
                record["script_sha256"], hashlib.sha256(b"exit 0\n").hexdigest()
            )
        self.audit.records.clear()
        self._run(("true",), "y" + _PIN)
        self.assertNotIn("script", self.audit.records[0])


if __name__ == "__main__":
    unittest.main()
