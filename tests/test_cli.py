import base64
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from keepassbro import broker, cli, client
from keepassbro.vault import Vault
from tests.make_fake_db import make


_BROKER_ERRORS = {
    "denied": 77,
    "no_answer": 75,
    "busy": 75,
    "grant_ended": 75,
    "executable_changed": 75,
    "timeout": 124,
    "executable_not_found": 127,
    "bad_request": 2,
    "no_such_field": 2,
    "stopping": 69,
    "scrub_off": 69,
    "internal_error": 70,
    "from_a_newer_agent": 70,
}


class _Prompter:
    locked = False

    def __init__(self, decision):
        self.decision = decision

    def idle(self, request_number=None):

        self.statuses = getattr(self, "statuses", []) + ["<idle>"]


    def status(self, symbol, text, code):

        self.statuses = getattr(self, "statuses", []) + [text]


    def notify_granted(self, request):
        self.notified = getattr(self, "notified", []) + [request]

    def ask(self, request):
        return self.decision


class _Audit:
    def write(self, **record):
        pass


class _BrokenPipeBuffer:
    def write(self, _data):
        raise BrokenPipeError

    def flush(self):
        raise BrokenPipeError


class _BrokenPipeStream:
    buffer = _BrokenPipeBuffer()

    def fileno(self):
        raise OSError("no file descriptor")


@contextmanager
def _running_broker(directory, service):
    path = Path(directory) / "agent.sock"
    server = broker.create_server(path, service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield path
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
        try:
            path.unlink()
        except FileNotFoundError:
            pass


class CliTests(unittest.TestCase):
    def test_run_preserves_command_arguments_and_forwards_output(self):
        response = {
            "ok": True,
            "exit": 23,
            "stdout_b64": base64.b64encode(b"command output\n").decode("ascii"),
            "stderr_b64": base64.b64encode(b"command warning\n").decode("ascii"),
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        command = ["/tmp/tool with spaces", "--why", "two words", "--", "x"]
        with patch.dict(
            os.environ,
            {"API_REGION": "test-region", "HOME": "/client/home"},
        ):
            with patch("keepassbro.cli.client.run", return_value=response) as run:
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    result = cli.main(
                        [
                            "run",
                            "--why",
                            "show status",
                            "-e",
                            "TOKEN=service/token/password",
                            "--env",
                            "API_REGION",
                            "--env",
                            "HOME",
                            "--timeout",
                            "3",
                            "--",
                            *command,
                        ]
                    )

        self.assertEqual(result, 23)
        self.assertEqual(run.call_args.args[:3], (
            "show status",
            {"TOKEN": "service/token/password"},
            command,
        ))
        self.assertEqual(
            run.call_args.kwargs,
            {
                "timeout": 3,
                "pass_env": {"API_REGION": "test-region", "HOME": "/client/home"},
                "root": False,
            },
        )
        self.assertEqual(stdout.getvalue(), "command output\n")
        self.assertEqual(stderr.getvalue(), "command warning\n")

    def test_only_root_goes_without_secrets(self):
        response = {"ok": True, "exit": 0, "stdout_b64": "", "stderr_b64": ""}
        for options, status, calls in (([], 2, 0), (["--root"], 0, 1)):
            with patch("keepassbro.cli.client.run", return_value=response) as run:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    result = cli.main(["run", "--why", "x", *options, "--", "id"])
            self.assertEqual((result, run.call_count), (status, calls))
        self.assertIs(run.call_args.kwargs["root"], True)

    def test_missing_cli_environment_variable_returns_two_without_contacting_agent(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            with patch("keepassbro.cli.client.run") as run:
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    result = cli.main(
                        [
                            "run",
                            "--why",
                            "test missing environment",
                            "-e",
                            "TOKEN=service/token/password",
                            "--env",
                            "MISSING_VALUE",
                            "--",
                            "/bin/true",
                        ]
                    )

        self.assertEqual(result, 2)
        self.assertIn("environment variable is not set: MISSING_VALUE", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())
        run.assert_not_called()

    def test_missing_cli_environment_name_is_escaped_in_error(self):
        unsafe_name = "MISSING\nESC\x1b"
        stderr = io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            with patch("keepassbro.cli.client.run") as run:
                with redirect_stderr(stderr):
                    result = cli.main(
                        [
                            "run",
                            "--why",
                            "test missing environment",
                            "-e",
                            "TOKEN=service/token/password",
                            "--env",
                            unsafe_name,
                            "--",
                            "/bin/true",
                        ]
                    )

        self.assertEqual(result, 2)
        self.assertIn(r"MISSING\nESC\x1b", stderr.getvalue())
        self.assertNotIn("\x1b", stderr.getvalue())
        self.assertNotIn("MISSING\nESC", stderr.getvalue())
        run.assert_not_called()

    def test_run_converts_signal_exit_status_to_shell_status(self):
        response = {
            "ok": True,
            "exit": -9,
            "stdout_b64": "",
            "stderr_b64": "",
            "truncated": False,
        }
        with patch("keepassbro.cli.client.run", return_value=response):
            result = cli.main(
                ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
            )
        self.assertEqual(result, 137)

    def test_run_warns_after_output_when_truncated(self):
        for truncated in (False, True):
            with self.subTest(truncated=truncated):
                response = {
                    "ok": True,
                    "exit": 0,
                    "stdout_b64": base64.b64encode(b"command output\n").decode("ascii"),
                    "stderr_b64": base64.b64encode(b"command warning\n").decode("ascii"),
                    "truncated": truncated,
                }
                stdout = io.StringIO()
                stderr = io.StringIO()
                with patch("keepassbro.cli.client.run", return_value=response):
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        result = cli.main(
                            ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                        )

                self.assertEqual(result, 0)
                self.assertEqual(stdout.getvalue(), "command output\n")
                expected_stderr = "command warning\n"
                if truncated:
                    expected_stderr += "keepassbro: output truncated\n"
                self.assertEqual(stderr.getvalue(), expected_stderr)

    def test_run_says_that_the_agent_was_stopping(self):
        response = {
            "ok": True, "exit": -15, "stdout_b64": "", "stderr_b64": "",
            "truncated": False, "agent_stopping": True,
        }
        stderr = io.StringIO()
        with patch("keepassbro.cli.client.run", return_value=response):
            with redirect_stderr(stderr):
                result = cli.main(
                    ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                )
        self.assertEqual(result, 143)
        self.assertIn("the agent is stopping", stderr.getvalue())

    def test_run_broken_stdout_preserves_stderr_and_returns_one(self):
        response = {
            "ok": True,
            "exit": 0,
            "stdout_b64": base64.b64encode(b"cannot write this\n").decode("ascii"),
            "stderr_b64": base64.b64encode(b"stderr preserved\n").decode("ascii"),
            "truncated": False,
        }
        stderr = io.StringIO()
        with patch("keepassbro.cli.client.run", return_value=response):
            with redirect_stdout(_BrokenPipeStream()), redirect_stderr(stderr):
                result = cli.main(
                    ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                )

        self.assertEqual(result, 1)
        self.assertEqual(stderr.getvalue(), "stderr preserved\n")
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_client_error_returns_70_for_run_and_ls(self):
        with patch("keepassbro.cli.client.run", side_effect=client.ClientError):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                result = cli.main(
                    ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                )
        self.assertEqual(result, 70)
        self.assertIn("communication error", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

        with patch("keepassbro.cli.client.ls", side_effect=client.ClientError):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                result = cli.main(["ls"])
        self.assertEqual(result, 70)
        self.assertIn("communication error", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_run_getcwd_error_is_reported_without_traceback(self):
        stderr = io.StringIO()
        with patch("keepassbro.client.os.getcwd", side_effect=FileNotFoundError):
            with redirect_stderr(stderr):
                result = cli.main(
                    ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                )

        self.assertEqual(result, 2)
        self.assertIn("cannot determine current directory", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_run_keyboard_interrupt_returns_130_without_traceback(self):
        stderr = io.StringIO()
        with patch("keepassbro.cli.client.run", side_effect=KeyboardInterrupt):
            with redirect_stderr(stderr):
                result = cli.main(
                    ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                )

        self.assertEqual(result, 130)
        self.assertIn("wait interrupted", stderr.getvalue())
        self.assertIn("the command may still run", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_run_help_without_separator_returns_zero(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            result = cli.main(["run", "-h"])

        self.assertEqual(result, 0)
        self.assertIn("usage: keepassbro run", stdout.getvalue())
        self.assertIn("--env NAME", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

    def test_run_reports_each_protocol_error_with_its_exit_code(self):
        for code, status in _BROKER_ERRORS.items():
            with self.subTest(code=code):
                stdout = io.StringIO()
                stderr = io.StringIO()
                response = {
                    "ok": False,
                    "error": code,
                    "message": f"safe response for {code}",
                }
                with patch("keepassbro.cli.client.run", return_value=response):
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        result = cli.main(
                            ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                        )
                self.assertEqual(result, status)
                self.assertIn(f"keepassbro: safe response for {code}", stderr.getvalue())
                self.assertEqual(stdout.getvalue(), "")

    def test_run_handles_malformed_error_code_without_crashing(self):
        stderr = io.StringIO()
        response = {"ok": False, "error": ["denied"], "message": None}
        with patch("keepassbro.cli.client.run", return_value=response):
            with redirect_stderr(stderr):
                result = cli.main(
                    ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                )
        self.assertEqual(result, 70)
        self.assertIn("keepassbro agent returned an error", stderr.getvalue())

    def test_missing_agent_returns_69_with_message(self):
        stderr = io.StringIO()
        with patch(
            "keepassbro.cli.client.run", side_effect=client.AgentUnavailable
        ):
            with redirect_stderr(stderr):
                result = cli.main(
                    ["run", "--why", "test", "-e", "TOKEN=service/token/password", "--", "/bin/true"]
                )
        self.assertEqual(result, 69)
        self.assertIn("keepassbro agent is not running", stderr.getvalue())

    def test_ls_prints_field_addresses_without_values(self):
        response = {
            "ok": True,
            "entries": [
                {"path": "service/token", "fields": ["username", "password"]}
            ],
        }
        stdout = io.StringIO()
        with patch("keepassbro.cli.client.ls", return_value=response):
            with redirect_stdout(stdout):
                result = cli.main(["ls"])
        self.assertEqual(result, 0)
        self.assertEqual(
            stdout.getvalue(),
            "service/token/username\nservice/token/password\n",
        )

    def test_run_end_to_end_with_fake_database_and_stub_approval(self):
        password = "fake-test-database-password"
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "fake.kdbx"
            make(database_path, password)
            vault = Vault.open(database_path, password)
            service = broker.Broker(
                vault,
                prompter=_Prompter("once"),
                audit=_Audit(),
            )
            with _running_broker(directory, service) as socket_path:
                stdout = io.StringIO()
                stderr = io.StringIO()
                with patch.dict(
                    os.environ,
                    {
                        "KEEPASSBRO_SOCK": os.fspath(socket_path),
                        "API_REGION": "test-region",
                    },
                ):
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        result = cli.main(
                            [
                                "run",
                                "--why",
                                "print fake database token",
                                "-e",
                                "TOKEN=porkbun/api-key/password",
                                "--env",
                                "API_REGION",
                                "--timeout",
                                "5",
                                "--",
                                sys.executable,
                                "-c",
                                "import os; print(os.environ['TOKEN']); print('region=' + os.environ['API_REGION']); print('command stderr', file=__import__('sys').stderr)",
                            ]
                        )

        self.assertEqual(result, 0)
        self.assertEqual(stdout.getvalue(), "[hidden:TOKEN]\nregion=test-region\n")
        self.assertEqual(stderr.getvalue(), "command stderr\n")
        self.assertNotIn("FAKE-porkbun-key-123456", stdout.getvalue())

    def test_run_end_to_end_converts_sigkill_to_137(self):
        password = "fake-test-database-password"
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "fake.kdbx"
            make(database_path, password)
            vault = Vault.open(database_path, password)
            service = broker.Broker(
                vault,
                prompter=_Prompter("once"),
                audit=_Audit(),
            )
            with _running_broker(directory, service) as socket_path:
                environment = dict(os.environ)
                environment["KEEPASSBRO_SOCK"] = os.fspath(socket_path)
                environment["KEEPASSBRO_LOG"] = os.fspath(Path(directory) / "log.jsonl")
                environment["API_REGION"] = "test-region"
                result = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "keepassbro",
                        "run",
                        "--why",
                        "test signal status",
                        "-e",
                        "TOKEN=porkbun/api-key/password",
                        "--env",
                        "API_REGION",
                        "--timeout",
                        "5",
                        "--",
                        "sh",
                        "-c",
                        'test "$API_REGION" = test-region && kill -9 $$',
                    ],
                    cwd=Path(__file__).resolve().parents[1],
                    env=environment,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )

        self.assertEqual(result.returncode, 137)


if __name__ == "__main__":
    unittest.main()
