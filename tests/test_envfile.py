import io
import os
from pathlib import Path
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

from keepassbro import cli, envfile


class ParseTests(unittest.TestCase):
    def test_references_and_plain_variables(self):
        text = (
            "# comment\n\n"
            "TOKEN=keepassbro://service/api key/password\n"
            "export KEY = \"keepassbro://a/b # c/notes\"  # comment\r\n"
            "SINGLE='keepassbro://a/b/custom field'\n"
            "  PORT=1433 # default\n"
            "URL=http://host/#part\n"
            "EMPTY=\n"
            "dotted.name-x=1\n"
            'PEM="line one\nTOKEN=not a line\nend\\n"\n'
            "LAST=keepassbro://a/b/url"
        )
        references, literals = envfile.parse(text)
        self.assertEqual(
            references,
            {
                "TOKEN": "service/api key/password",
                "KEY": "a/b # c/notes",
                "SINGLE": "a/b/custom field",
                "LAST": "a/b/url",
            },
        )
        self.assertEqual(
            literals,
            {
                "PORT": "1433",
                "URL": "http://host/#part",
                "EMPTY": "",
                "dotted.name-x": "1",
                "PEM": "line one\nTOKEN=not a line\nend\n",
            },
        )

    def test_errors_name_the_line_and_never_the_content(self):
        for text, expected in (
            ("A=1\nFAKE-leaked-line\n", "line 2 is not NAME=VALUE"),
            ('A=1\n\nB="FAKE-leaked\nC=2\n', "line 3 has a wrong quoted value"),
            ("B='x' FAKE-leaked\n", "line 1 has a wrong quoted value"),
            ("B=keepassbro://FAKE-leaked\n", "line 1: B must be keepassbro://ENTRY/PATH/FIELD"),
            ("B=keepassbro://FAKE-leaked/\n", "line 1: B must be"),
            ("B=keepassbro:///FAKE-leaked\n", "line 1: B must be"),
            ("B=keepassbro:/FAKE/a/b\n", "line 1: B must be"),
            ("B=KEEPASSBRO://FAKE/a/b\n", "line 1: B must be"),
            ("B=1\nB=keepassbro://a/b/FAKE-leaked\n", "line 2 defines B again"),
            ("B=keepassbro://a/b/c\nB=FAKE-leaked\n", "line 2 defines B again"),
        ):
            with self.subTest(text=text):
                with self.assertRaises(envfile.EnvFileError) as caught:
                    envfile.parse(text)
                self.assertIn(expected, str(caught.exception))
                self.assertNotIn("FAKE", str(caught.exception))

    def test_unusable_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            for content, expected in (
                (b"A=\xff\xfe", "not UTF-8"),
                (b"#" * (1024 * 1024 + 1), "over 1 MiB"),
            ):
                path.write_bytes(content)
                with self.assertRaisesRegex(envfile.EnvFileError, expected):
                    envfile.read(path)
            with self.assertRaises(envfile.EnvFileError):
                envfile.read(directory)
            path.write_bytes(b"\xef\xbb\xbfA=keepassbro://a/b/c\n")
            self.assertEqual(envfile.read(path), ({"A": "a/b/c"}, {}))


class RunTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.fspath(Path(directory.name) / ".env")

    def _run(self, text, *arguments):
        Path(self.path).write_text(text)
        response = {
            "ok": True, "exit": 0, "stdout_b64": "", "stderr_b64": "", "truncated": False
        }
        stderr = io.StringIO()
        with patch("keepassbro.cli.client.run", return_value=response) as run:
            with redirect_stderr(stderr):
                status = cli.main(
                    ["run", "--why", "x", "--env-file", self.path, *arguments, "--", "true"]
                )
        return status, run, stderr.getvalue()

    def test_file_and_options_together(self):
        status, run, stderr = self._run(
            "A=keepassbro://a/b/c\nPORT=1433\nMODE=FAKE-literal\n",
            "-e", "B=keepassbro://d/e/f", "--env", "PORT",
        )
        self.assertEqual(status, 0)
        self.assertEqual(run.call_args.args[1], {"A": "a/b/c", "B": "d/e/f"})
        self.assertEqual(run.call_args.kwargs["pass_env"], {"PORT": "1433"})
        self.assertIn("not passed from the env file (use --env NAME): MODE\n", stderr)
        self.assertNotIn("FAKE", stderr)

    def test_file_works_with_root(self):
        status, run, _ = self._run("A=keepassbro://a/b/c\n", "--root")
        self.assertEqual(status, 0)
        self.assertEqual(run.call_args.args[1], {"A": "a/b/c"})
        self.assertIs(run.call_args.kwargs["root"], True)
        self.assertEqual(self._run("A=1\n", "--root")[0], 2)

    def test_a_secret_that_looks_like_a_name_is_not_printed(self):
        for text in ("FAKEtokenFAKE==\n", "A=keepassbro://a/b/c\nFAKEtokenFAKE==\n"):
            self.assertNotIn("FAKE", self._run(text)[2])

    def test_many_lines_are_parsed_quickly(self):
        started = time.process_time()
        envfile.parse("A=1\n" * 250_000)
        self.assertLess(time.process_time() - started, 5)

    def test_file_value_wins_over_the_environment(self):
        with patch.dict(os.environ, {"PORT": "1"}):
            _, run, _ = self._run("A=keepassbro://a/b/c\nPORT=2\n", "--env", "PORT")
        self.assertEqual(run.call_args.kwargs["pass_env"], {"PORT": "2"})

    def test_conflicts_and_missing_secrets_do_not_reach_the_agent(self):
        for text, arguments, expected in (
            ("PORT=1\n", (), "no keepassbro:// references"),
            ("PORT=1\n", ("-e", "A=d/e/f"), "no keepassbro:// references"),
            ("A=keepassbro://a/b/c\n", ("-e", "A=d/e/f"), "A is already defined"),
            ("A=1\nB=keepassbro://a/b/c\n", ("-e", "A=d/e/f"), "A is both"),
            ("broken\n", (), "line 1 is not NAME=VALUE"),
        ):
            with self.subTest(text=text):
                status, run, stderr = self._run(text, *arguments)
                self.assertEqual(status, 2)
                self.assertIn(expected, stderr)
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
