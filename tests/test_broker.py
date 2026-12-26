import base64
from contextlib import contextmanager
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from keepassbro import broker, cli
from keepassbro.runner import Result
from keepassbro.vault import NoSuchField
from tests import make_fake_db


class _Vault:
    def __init__(self, values=None):
        self.values = values or {"service/token/password": "secret-value"}
        self.resolve_calls = []

    def list(self):
        return [{"path": "service/token", "fields": ["password"]}]

    def asks_every_time(self, _reference):
        return False

    def resolve(self, reference):
        self.resolve_calls.append(reference)
        try:
            return self.values[reference]
        except KeyError:
            raise NoSuchField("field not available")


_FAKE_PIN = "Fake-PIN-7391"


class _Prompter:
    locked = False

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.requests = []

    def idle(self, request_number=None):
        self.events = getattr(self, "events", []) + ["idle"]
        idle_status = "<idle>" if request_number is None else f"#{request_number} <idle>"
        self.statuses = getattr(self, "statuses", []) + [idle_status]


    def status(self, symbol, text, code, urgent=False):
        self.status_calls = getattr(self, "status_calls", []) + [(symbol, text, code)]
        self.events = getattr(self, "events", []) + [f"status:{text}"]
        self.statuses = getattr(self, "statuses", []) + [text]

    def rejected(self, request_number, message):
        stamp = datetime.now().strftime("%H:%M:%S")
        self.status("!", f"#{request_number} {stamp} {message}", broker.DIM)
        self.idle()


    def notify_granted(self, request):
        self.notified = getattr(self, "notified", []) + [request]

    def ask(self, request):
        self.requests.append(request)
        self.events = getattr(self, "events", []) + ["ask"]
        return self.decisions.pop(0)


class _Audit:
    def __init__(self):
        self.records = []
        self.lock = threading.Lock()

    def write(self, **record):
        with self.lock:
            self.records.append(record)


class _Runner:
    def __init__(
        self,
        stdout=b"got secret-value",
        stderr=b"",
        exit_code=0,
        truncated=False,
        timed_out=False,
    ):
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = exit_code
        self.truncated = truncated
        self.timed_out = timed_out
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return Result(
            exit=self.exit_code,
            stdout=self.stdout,
            stderr=self.stderr,
            truncated=self.truncated,
            timed_out=self.timed_out,
        )


@contextmanager
def _running_server(directory, test_broker):
    path = Path(directory) / "agent.sock"
    server = broker.create_server(path, test_broker)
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


def _request(path, request):
    return _request_raw(path, json.dumps(request).encode("utf-8") + b"\n")


def _request_raw(path, payload):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(5)
    try:
        connection.connect(os.fspath(path))
        connection.sendall(payload)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        connection.close()
    return json.loads(b"".join(chunks).decode("utf-8"))


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.request = {
            "op": "run",
            "why": "rotate service token",
            "env": {"SERVICE_TOKEN": "service/token/password"},
            "argv": ["/bin/echo", "ready"],
            "cwd": "/tmp",
            "client_env": {"PATH": "/usr/bin", "SERVICE_TOKEN": "client-value"},
        }

    def _make_broker(self, decisions=(), values=None, runner=None):
        self.vault = _Vault(values)
        self.prompter = _Prompter(decisions)
        self.audit = _Audit()
        self.runner = runner or _Runner()
        return broker.Broker(
            self.vault,
            prompter=self.prompter,
            audit=self.audit,
            runner=self.runner,
        )

    def _limit_error(self, request):
        values = broker._validate_run_request(request)
        self.assertIsNotNone(values)
        result = broker._run_request_limit_error(values)
        return None if result is None else result[1]

    def test_run_defaults_and_timeout_range(self):
        request = dict(self.request)
        request.pop("cwd")
        values = broker._validate_run_request(request)

        self.assertIsNone(values["cwd"])
        self.assertEqual(values["pass_env"], {})
        self.assertEqual(values["timeout"], 600)
        self.assertEqual(broker.MAX_TIMEOUT, 600)
        self.assertIsNone(
            broker._validate_run_request(dict(request, timeout=600.1))
        )

    def test_prompt_limit_boundaries(self):
        cases = (
            ("command chars at limit", dict(self.request, argv=["x" * 1000]), None),
            (
                "command chars over limit",
                dict(self.request, argv=["x" * 1001]),
                "1000-character",
            ),
            (
                "command lines at limit",
                dict(self.request, argv=["\n".join(["x"] * 15)]),
                None,
            ),
            (
                "command lines over limit",
                dict(self.request, argv=["\n".join(["x"] * 16)]),
                "15-line",
            ),
            ("reason at limit", dict(self.request, why="r" * 200), None),
            (
                "reason over limit",
                dict(self.request, why="r" * 201),
                "200-character",
            ),
            (
                "secret count at limit",
                dict(
                    self.request,
                    env={f"SECRET_{index}": "ref" for index in range(8)},
                ),
                None,
            ),
            (
                "secret count over limit",
                dict(
                    self.request,
                    env={f"SECRET_{index}": "ref" for index in range(9)},
                ),
                "8-secret",
            ),
            (
                "secret reference at limit",
                dict(self.request, env={"SERVICE_TOKEN": "r" * 200}),
                None,
            ),
            (
                "secret reference over limit",
                dict(self.request, env={"SERVICE_TOKEN": "r" * 201}),
                "200-character",
            ),
            (
                "--env count at limit",
                dict(
                    self.request,
                    pass_env={f"REGION_{index}": "v" for index in range(8)},
                ),
                None,
            ),
            (
                "--env count over limit",
                dict(
                    self.request,
                    pass_env={f"REGION_{index}": "v" for index in range(9)},
                ),
                "8-variable --env",
            ),
            (
                "--env value size at limit",
                dict(self.request, pass_env={"REGION": "v" * 500}),
                None,
            ),
            (
                "--env value size over limit",
                dict(self.request, pass_env={"REGION": "v" * 501}),
                "500-character",
            ),
        )
        for label, request, error_fragment in cases:
            with self.subTest(label=label):
                result = self._limit_error(request)
                if error_fragment is None:
                    self.assertIsNone(result)
                else:
                    self.assertIn(error_fragment, result)

    def test_prompt_limits_measure_displayed_safe_text(self):
        command = "x" * 997 + "\x1b"
        self.assertIn(
            "1000-character",
            self._limit_error(dict(self.request, argv=[command])),
        )

        reference = "r" * 197 + "\x1b"
        self.assertIn(
            "200-character",
            self._limit_error(dict(self.request, env={"SERVICE_TOKEN": reference})),
        )

        value = "v" * 496 + "\x1b"
        self.assertIsNone(
            self._limit_error(dict(self.request, pass_env={"REGION": value}))
        )
        self.assertIn(
            "500-character",
            self._limit_error(
                dict(self.request, pass_env={"REGION": value + "v"})
            ),
        )

    def test_over_limit_request_is_logged_and_shown_once_without_values(self):
        service = self._make_broker(["once"])
        request = dict(
            self.request,
            why="private-reason-value",
            env={"PRIVATE_NAME": "private-secret-reference"},
            argv=["x" * 1001],
        )

        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "bad_request")
        self.assertIn("1000-character", response["message"])
        self.assertIn("move the command to a file", response["message"])
        for secret_text in ("private-reason-value", "private-secret-reference", "x" * 1001):
            self.assertNotIn(secret_text, json.dumps(response))
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(
            self.audit.records,
            [{"pid": os.getpid(), "error": "bad_request", "limit": "command_length"}],
        )
        self.assertEqual(
            len(self.prompter.status_calls),
            1,
        )
        self.assertEqual(self.prompter.status_calls[0][0], "!")
        self.assertEqual(self.prompter.status_calls[0][2], broker.DIM)
        self.assertTrue(self.prompter.status_calls[0][1].startswith("#1 "))
        self.assertRegex(
            self.prompter.status_calls[0][1], r"^#1 \d{2}:\d{2}:\d{2} "
        )
        self.assertIn(response["message"], self.prompter.status_calls[0][1])
        self.assertIn("idle", self.prompter.events)

    def test_second_question_appears_while_first_real_command_runs(self):
        first_started = threading.Event()
        first_finished = threading.Event()
        second_asked = threading.Event()

        class _WatchingPrompter(_Prompter):
            def ask(inner_self, request):
                result = super(_WatchingPrompter, inner_self).ask(request)
                if request["argv"][-1] == "second":
                    second_asked.set()
                return result

        def run_real_command(argv, **kwargs):
            is_first = argv[0] == "/bin/sleep"
            if is_first:
                first_started.set()
            result = broker.runner_module.run(argv, **kwargs)
            if is_first:
                first_finished.set()
            return result

        self.vault = _Vault()
        self.prompter = _WatchingPrompter(["once", "once"])
        self.audit = _Audit()
        service = broker.Broker(
            self.vault,
            prompter=self.prompter,
            audit=self.audit,
            runner=run_real_command,
        )
        responses = {}
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                first = threading.Thread(
                    target=lambda: responses.update(
                        first=_request(path, dict(self.request, argv=["/bin/sleep", "2"]))
                    ),
                    daemon=True,
                )
                first.start()
                self.assertTrue(first_started.wait(timeout=2))
                second = threading.Thread(
                    target=lambda: responses.update(
                        second=_request(path, dict(self.request, argv=["/bin/true", "second"]))
                    ),
                    daemon=True,
                )
                second.start()
                self.assertTrue(second_asked.wait(timeout=1))
                self.assertFalse(first_finished.is_set())
                second.join(timeout=2)
                self.assertFalse(second.is_alive())
                self.assertTrue(responses["second"]["ok"])
                self.assertFalse(first_finished.is_set())
                first.join(timeout=4)
                self.assertFalse(first.is_alive())
        self.assertTrue(responses["first"]["ok"])

    def test_handle_without_delivered_does_not_block_the_next_request(self):
        service = self._make_broker(["once", "once"])
        first_response = service.handle(self.request, os.getpid(), parent_cmdline=[])
        self.assertTrue(first_response["ok"])
        second_done = threading.Event()

        def second_request():
            response = service.handle(self.request, os.getpid(), parent_cmdline=[])
            self.assertTrue(response["ok"])
            second_done.set()

        second = threading.Thread(target=second_request, daemon=True)
        second.start()
        self.assertTrue(second_done.wait(timeout=1))
        second.join(timeout=1)

    def test_revoked_grant_is_checked_again_before_launch(self):
        service = self._make_broker()
        initial_check_finished = threading.Event()
        continue_check = threading.Event()

        class _PausedGrants(broker.Grants):
            def __init__(inner_self):
                super().__init__()
                inner_self.pause = True

            def check(inner_self, *args, **kwargs):
                matched = super(_PausedGrants, inner_self).check(*args, **kwargs)
                if inner_self.pause:
                    inner_self.pause = False
                    initial_check_finished.set()
                    continue_check.wait(timeout=2)
                return matched

        grants = _PausedGrants()
        values = broker._validate_run_request(self.request)
        cwd = os.path.realpath(values["cwd"])
        exe = broker._resolve_executable(values["argv"][0], cwd)
        identity = broker._executable_identity(exe)
        grants.add(
            frozenset(values["env"].values()),
            tuple(values["argv"]),
            cwd,
            exe,
            ttl=broker._HOUR_SECONDS,
            exe_identity=(identity, None),
            pass_env=values["pass_env"],
        )
        service.grants = grants
        result = {}
        request_thread = threading.Thread(
            target=lambda: result.update(
                service.handle(self.request, os.getpid(), parent_cmdline=[])
            ),
            daemon=True,
        )
        request_thread.start()
        self.assertTrue(initial_check_finished.wait(timeout=1))
        self.assertEqual(grants.clear(), 1)
        continue_check.set()
        request_thread.join(timeout=2)

        self.assertFalse(request_thread.is_alive())
        self.assertEqual(result["error"], "grant_ended")
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(len(getattr(self.prompter, "notified", [])), 1)
        self.assertTrue(
            any(
                "Hour grant expired or was revoked - not run" in text
                for text in self.prompter.statuses
            )
        )
        self.assertEqual(
            self.audit.records,
            [
                {
                    "pid": os.getpid(),
                    "parent_cmdline": [],
                    "cwd": cwd,
                    "exe": exe,
                    "why": self.request["why"],
                    "env": self.request["env"],
                    "pass_env": [],
                    "argv": self.request["argv"],
                    "decision": "hour",
                    "exit": None,
                    "granted": True,
                    "grant_revoked_or_expired": True,
                }
            ],
        )

    def test_environment_names_are_validated_for_secrets_and_passthrough(self):
        blocked_names = (
            "1INVALID",
            "BAD-NAME",
            "LD_PRELOAD",
            "BASH_ENV",
            "BASH_FUNC_TEST",
            "ENV",
            "IFS",
            "PATH",
            "SHELLOPTS",
            "BASHOPTS",
            "PYTHONPATH",
            "PERL5OPT",
            "RUBYOPT",
            "NODE_OPTIONS",
            "GIT_CONFIG",
            "http_proxy",
            "HTTP_proxy",
            "CURL_HOME",
            "NODE_EXTRA_CA_CERTS",
            "XDG_CONFIG_HOME",
            "PERLLIB",
            "PERLIO",
            "GEM_HOME",
            "GEM_PATH",
            "NODE_COMPILE_CACHE",
            "OPENSSL_CONF",
            "SSLKEYLOGFILE",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "NODE_PATH",
            "WGETRC",
            "LOCPATH",
            "NLSPATH",
            "GLIBC_TUNABLES",
            "SUDO_ASKPASS",
            "GNUPGHOME",
            "LESSOPEN",
            "PAGER",
            "EDITOR",
            "VISUAL",
            "LANG",
            "LC_ALL",
            "TZ",
            "TMPDIR",
            "GCONV_PATH",
            "JAVA_TOOL_OPTIONS",
            "PS4",
            "PROMPT_COMMAND",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "CURL_CA_BUNDLE",
            "REQUESTS_CA_BUNDLE",
        )
        for name in blocked_names:
            with self.subTest(field="pass_env", name=name):
                self.assertIsNone(
                    broker._validate_run_request(
                        dict(self.request, pass_env={name: "value"})
                    )
                )
            with self.subTest(field="env", name=name):
                self.assertIsNone(
                    broker._validate_run_request(
                        dict(self.request, env={name: "service/token/password"})
                    )
                )

        self.assertIsNotNone(
            broker._validate_run_request(
                dict(self.request, pass_env={"HOME": "/home/client", "API_KEY": ""})
            )
        )

    def test_environment_name_length_is_limited_to_64(self):
        self.assertEqual(broker.MAX_ENV_NAME_CHARS, 64)
        name = "A" * 64
        for request in (
            dict(self.request, env={name: "service/token/password"}),
            dict(self.request, pass_env={name: "value"}),
        ):
            values = broker._validate_run_request(request)
            self.assertIsNotNone(values)
            self.assertIsNone(broker._run_request_limit_error(values))

        for too_long in ("A" * 65, "A" * 3000):
            for request in (
                dict(self.request, env={too_long: "service/token/password"}),
                dict(self.request, pass_env={too_long: "value"}),
            ):
                values = broker._validate_run_request(request)
                self.assertIsNotNone(values)
                limit_error = broker._run_request_limit_error(values)
                self.assertEqual(limit_error[0], "environment_name_length")
                self.assertIn("64-character", limit_error[1])
                self.assertIn("shorten the name", limit_error[1])

    def test_overlong_environment_name_is_rejected_before_resolving_secrets(self):
        service = self._make_broker(["once"])
        request = dict(
            self.request,
            env={"PRIVATE_" + "A" * 65: "private-reference"},
        )

        response = service.handle(request, os.getpid(), parent_cmdline=[])

        self.assertEqual(response["error"], "bad_request")
        self.assertIn("64-character", response["message"])
        self.assertNotIn("PRIVATE_", response["message"])
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(
            self.audit.records,
            [
                {
                    "pid": os.getpid(),
                    "error": "bad_request",
                    "limit": "environment_name_length",
                }
            ],
        )

    def test_duplicate_pass_environment_and_secret_name_is_bad_request(self):
        request = dict(
            self.request,
            pass_env={"SERVICE_TOKEN": "client-value"},
        )

        self.assertIsNone(broker._validate_run_request(request))

    def test_client_environment_is_ignored_even_when_malformed(self):
        request = dict(self.request, client_env={"PATH": 123, "bad=name": None})

        self.assertIsNotNone(broker._validate_run_request(request))

    def test_ls_returns_entry_metadata(self):
        service = self._make_broker()
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, {"op": "ls"})

        self.assertEqual(
            response,
            {
                "ok": True,
                "entries": [{"path": "service/token", "fields": ["password"]}],
            },
        )
        (record,) = self.audit.records
        self.assertEqual(record["op"], "ls")
        self.assertEqual(record["pid"], os.getpid())
        self.assertEqual(record["entries"], 1)
        self.assertIsInstance(record["parent_cmdline"], list)
        self.assertEqual(self.prompter.requests, [])

    def test_unanswered_question_is_told_apart_in_the_log(self):
        service = self._make_broker(["timeout", "deny"])
        for expected in (True, None):
            response = service.handle(self.request, os.getpid(), parent_cmdline=[])
            self.assertEqual(response["error"], "no_answer" if expected else "denied")
            self.assertEqual(self.audit.records[-1]["decision"], "deny")
            self.assertIs(self.audit.records[-1].get("prompt_timeout"), expected)

    def test_output_of_exactly_the_limit_is_not_shortened_silently(self):
        output = b"." * (1024 * 1024 + broker.longest_match(["secret-value"]))
        for truncated in (False, True):
            service = self._make_broker(
                ["once"], runner=_Runner(stdout=output, truncated=truncated)
            )
            response = service.handle(self.request, os.getpid(), [])
            shown = base64.b64decode(response["stdout_b64"])
            self.assertEqual(len(shown), 1024 * 1024)
            self.assertTrue(response["truncated"])
        output = b"secret-value" * 20 + output[240:]
        service = self._make_broker(["once"], runner=_Runner(stdout=output))
        response = service.handle(self.request, os.getpid(), [])
        shown = base64.b64decode(response["stdout_b64"])
        self.assertEqual(len(shown), min(len(output) - 20 * 4, 1024 * 1024))

    def test_secret_cut_off_by_the_output_limit_does_not_leak(self):
        secret = "secret-value"
        encoded = base64.b64encode(secret.encode()).decode()
        limit = 1024 * 1024 + broker.longest_match([secret])
        for form in (secret, encoded, secret.encode().hex()):
            for kept in range(1, len(form) + 1):
                # Masked repeats shorten the output, so its end is shown.
                filler = (secret + "\n") * 1000
                filler += "." * (limit - len(filler) - kept)
                output = (filler + form[:kept]).encode()
                self.assertEqual(len(output), limit)
                service = self._make_broker(
                    ["once"], runner=_Runner(stdout=output, truncated=True)
                )
                response = service.handle(self.request, os.getpid(), [])
                shown = base64.b64decode(response["stdout_b64"])
                self.assertTrue(response["truncated"])
                self.assertEqual(shown[-1:], b".", (form, kept))
                self.assertEqual(shown.count(b"[hidden:SERVICE_TOKEN]"), 1000)

    def test_deny_does_not_run_command(self):
        service = self._make_broker(["deny"])
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                with patch(
                    "keepassbro.broker.tempfile.mkdtemp",
                    side_effect=AssertionError("denied runs must not allocate HOME"),
                ):
                    response = _request(path, self.request)

        self.assertEqual(response["error"], "denied")
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(len(self.prompter.requests), 1)
        self.assertEqual(self.audit.records[0]["decision"], "deny")
        self.assertIsNone(self.audit.records[0]["exit"])

    def test_default_home_is_checked_for_each_approved_launch(self):
        service = self._make_broker(["once", "once"])
        real_mkdtemp = tempfile.mkdtemp
        created = []

        def record_tempdir(*args, **kwargs):
            path = real_mkdtemp(*args, **kwargs)
            created.append(path)
            return path

        with tempfile.TemporaryDirectory() as existing_home:
            with tempfile.TemporaryDirectory() as directory:
                with _running_server(directory, service) as path:
                    missing_home = os.path.join(existing_home, "missing")
                    with patch(
                        "keepassbro.broker.tempfile.mkdtemp",
                        side_effect=record_tempdir,
                    ) as mkdtemp, patch(
                        "keepassbro.broker._DEFAULT_HOME", missing_home
                    ):
                        first = _request(path, self.request)
                        with patch(
                            "keepassbro.broker._DEFAULT_HOME", existing_home
                        ):
                            second = _request(path, self.request)

        self.assertTrue(first["ok"])
        self.assertEqual(second["error"], "internal_error")
        self.assertEqual(len(service.runner.calls), 1)
        self.assertEqual(mkdtemp.call_count, 1)
        self.assertEqual(len(created), 1)
        self.assertTrue(
            any(
                f"HOME {existing_home} exists - not run" in text
                for text in self.prompter.statuses
            )
        )

    def _statuses(self, decisions, runner=None):
        service = self._make_broker(decisions, runner=runner)
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                _request(path, self.request)
        return getattr(self.prompter, "statuses", [])

    def test_status_after_approval_reports_run_delivery_and_idle(self):
        self.assertEqual(
            self._statuses(["once"]),
            [
                "#1 Running the command...",
                "#1 Command finished: exit code 0",
                "#1 Response delivered to the agent",
                "#1 <idle>",
            ],
        )

    def test_status_reports_nonzero_exit_and_timeout(self):
        self.assertIn(
            "Command finished: exit code 3",
            "\n".join(self._statuses(["once"], runner=_Runner(exit_code=3))),
        )
        self.assertIn(
            "Command timed out after 600s and was stopped",
            "\n".join(self._statuses(["once"], runner=_Runner(timed_out=True))),
        )

    def test_status_after_deny_reports_delivery_and_idle(self):
        self.assertEqual(
            self._statuses(["deny"]),
            ["#1 Response delivered to the agent", "#1 <idle>"],
        )

    def test_no_status_for_ls(self):
        service = self._make_broker()
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                _request(path, {"op": "ls"})
        self.assertEqual(getattr(self.prompter, "statuses", []), [])

    def test_once_uses_broker_environment_and_masks_secret_output(self):
        service = self._make_broker(["once"])
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, self.request)

        self.assertTrue(response["ok"])
        self.assertEqual(response["decision"], "once")
        self.assertEqual(response["exit"], 0)
        self.assertEqual(
            base64.b64decode(response["stdout_b64"]),
            b"got [hidden:SERVICE_TOKEN]",
        )
        self.assertEqual(len(self.runner.calls), 1)
        resolved_exe = os.path.realpath(self.request["argv"][0])
        self.assertEqual(self.runner.calls[0][0], tuple(self.request["argv"]))
        self.assertEqual(self.runner.calls[0][1]["executable"], resolved_exe)
        command_env = self.runner.calls[0][1]["env"]
        self.assertEqual(command_env["PATH"], broker._COMMAND_PATH)
        self.assertEqual(command_env["HOME"], "/nonexistent")
        self.assertTrue(Path(command_env["TMPDIR"]).name.startswith("keepassbro-"))
        self.assertFalse(Path(command_env["TMPDIR"]).exists())
        self.assertEqual(command_env["SERVICE_TOKEN"], "secret-value")
        self.assertNotIn("client-value", command_env.values())
        for name in ("USER", "LOGNAME", "LANG", "TZ"):
            if name in os.environ:
                self.assertEqual(command_env[name], os.environ[name])
        for name, value in os.environ.items():
            if name.startswith("LC_"):
                self.assertEqual(command_env[name], value)
        self.assertEqual(
            self.runner.calls[0][1]["cwd"], os.path.realpath("/tmp")
        )
        self.assertEqual(
            self.runner.calls[0][1]["limit"],
            1024 * 1024 + broker.longest_match(["secret-value"]),
        )
        self.assertEqual(self.audit.records[0]["env"], self.request["env"])
        self.assertEqual(self.audit.records[0]["exe"], resolved_exe)
        self.assertEqual(
            self.audit.records[0]["cwd"], os.path.realpath(self.request["cwd"])
        )
        self.assertEqual(self.prompter.requests[0]["exe"], resolved_exe)
        self.assertEqual(self.audit.records[0]["decision"], "once")
        self.assertIsNone(self.audit.records[0]["exit"])
        self.assertEqual(self.audit.records[1]["exit"], 0)
        self.assertFalse(self.audit.records[1]["timed_out"])
        self.assertNotIn("client-value", json.dumps(self.audit.records))
        self.assertNotIn("secret-value", json.dumps(self.audit.records))

    def test_pass_environment_is_shown_and_audited_by_name_only(self):
        service = self._make_broker(["once"])
        private_value = "client-value-that-must-not-be-logged"
        request = dict(
            self.request,
            pass_env={"HOME": "/client/home", "API_REGION": private_value},
        )
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertTrue(response["ok"])
        command_env = self.runner.calls[0][1]["env"]
        self.assertEqual(command_env["HOME"], "/client/home")
        self.assertEqual(command_env["API_REGION"], private_value)
        self.assertTrue(Path(command_env["TMPDIR"]).name.startswith("keepassbro-"))
        self.assertFalse(Path(command_env["TMPDIR"]).exists())
        prompt_env = self.prompter.requests[0]["pass_env"]
        self.assertEqual(prompt_env, request["pass_env"])
        self.assertEqual(
            [record["pass_env"] for record in self.audit.records if "decision" in record],
            [["HOME", "API_REGION"], ["HOME", "API_REGION"]],
        )
        self.assertNotIn(private_value, json.dumps(self.audit.records))

    def test_shell_pipeline_and_python_script_get_fresh_broker_environment(self):
        service = self._make_broker(["once", "once"], runner=broker.runner_module.run)
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "show_environment.py"
            script.write_text(
                "import os\n"
                "import stat\n"
                "print(os.environ['PATH'])\n"
                "print(os.environ['HOME'])\n"
                "print(os.environ['TMPDIR'])\n"
                "print(oct(stat.S_IMODE(os.stat(os.environ['TMPDIR']).st_mode)))\n"
                "print(len(os.listdir(os.environ['TMPDIR'])))\n",
                encoding="utf-8",
            )
            shell_request = dict(
                self.request,
                argv=["sh", "-c", "printf '%s\\n' \"$PATH\" \"$HOME\" \"$TMPDIR\" | cat"],
                cwd=directory,
            )
            python_request = dict(
                self.request,
                argv=["python3", os.fspath(script)],
                cwd=directory,
            )
            with _running_server(directory, service) as path:
                shell_response = _request(path, shell_request)
                python_response = _request(path, python_request)

        shell_lines = base64.b64decode(shell_response["stdout_b64"]).decode().splitlines()
        self.assertEqual(shell_lines[0], broker._COMMAND_PATH)
        self.assertEqual(shell_lines[1], "/nonexistent")
        self.assertTrue(Path(shell_lines[2]).name.startswith("keepassbro-"))
        self.assertFalse(Path(shell_lines[2]).exists())

        python_lines = base64.b64decode(python_response["stdout_b64"]).decode().splitlines()
        self.assertEqual(python_lines[0], broker._COMMAND_PATH)
        self.assertEqual(python_lines[1], "/nonexistent")
        self.assertTrue(Path(python_lines[2]).name.startswith("keepassbro-"))
        self.assertEqual(python_lines[3], "0o700")
        self.assertEqual(python_lines[4], "0")
        self.assertFalse(Path(python_lines[2]).exists())
        temporary_dirs = [shell_lines[2], python_lines[2]]
        self.assertNotEqual(temporary_dirs[0], temporary_dirs[1])

    def test_client_bash_env_and_pythonpath_are_ignored_by_real_processes(self):
        service = self._make_broker(["once", "once"], runner=broker.runner_module.run)
        with tempfile.TemporaryDirectory() as directory:
            directory_path = Path(directory)
            bash_marker = directory_path / "bash-env-ran"
            bash_env = directory_path / "bash-env.sh"
            bash_env.write_text(
                f"printf ran > {bash_marker}\n",
                encoding="utf-8",
            )
            python_marker = directory_path / "usercustomize-ran"
            python_path = directory_path / "python-path"
            python_path.mkdir()
            (python_path / "usercustomize.py").write_text(
                "from pathlib import Path\n"
                f"Path({str(python_marker)!r}).write_text('ran')\n",
                encoding="utf-8",
            )
            control_env = {"PATH": broker._COMMAND_PATH}
            subprocess.run(
                ["bash", "-c", "true"],
                env=dict(control_env, BASH_ENV=os.fspath(bash_env)),
                check=True,
                # bash ignores BASH_ENV when stdin is a socket (it assumes an
                # ssh session), so the control must not inherit the runner's.
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
            )
            self.assertTrue(bash_marker.exists())
            bash_marker.unlink()
            subprocess.run(
                [sys.executable, "-c", "pass"],
                env=dict(control_env, PYTHONPATH=os.fspath(python_path)),
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
            )
            self.assertTrue(python_marker.exists())
            python_marker.unlink()
            bash_request = dict(
                self.request,
                argv=["bash", "-c", "printf bash-clean"],
                cwd=directory,
                client_env={"BASH_ENV": os.fspath(bash_env)},
            )
            python_request = dict(
                self.request,
                argv=[sys.executable, "-c", "print('python-clean')"],
                cwd=directory,
                client_env={"PYTHONPATH": os.fspath(python_path)},
            )
            with _running_server(directory, service) as path:
                bash_response = _request(path, bash_request)
                python_response = _request(path, python_request)

        self.assertTrue(bash_response["ok"])
        self.assertEqual(base64.b64decode(bash_response["stdout_b64"]), b"bash-clean")
        self.assertFalse(bash_marker.exists())
        self.assertTrue(python_response["ok"])
        self.assertEqual(
            base64.b64decode(python_response["stdout_b64"]), b"python-clean\n"
        )
        self.assertFalse(python_marker.exists())

    @unittest.skipUnless(
        shutil.which("cc"), "cc is unavailable; cannot build the LD_PRELOAD probe"
    )
    def test_client_ld_preload_is_ignored_by_real_process(self):
        service = self._make_broker(["once"], runner=broker.runner_module.run)
        with tempfile.TemporaryDirectory() as directory:
            library = Path(directory) / "preload.so"
            marker = Path(directory) / "ld-preload-ran"
            source = (
                "#include <stdio.h>\n"
                "__attribute__((constructor)) static void probe(void) {\n"
                f'  FILE *file = fopen("{marker}", "w");\n'
                "  if (file) { fputs(\"ran\", file); fclose(file); }\n"
                "}\n"
            )
            subprocess.run(
                [shutil.which("cc"), "-shared", "-fPIC", "-x", "c", "-o", library, "-"],
                input=source.encode("utf-8"),
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                ["/usr/bin/true"],
                env=dict(os.environ, LD_PRELOAD=os.fspath(library)),
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            self.assertTrue(marker.exists())
            marker.unlink()
            request = dict(
                self.request,
                argv=["/usr/bin/true"],
                cwd=directory,
                client_env={"LD_PRELOAD": os.fspath(library)},
            )
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertTrue(response["ok"])
        self.assertFalse(marker.exists())

    def test_client_home_configs_and_tmpdir_startup_race_do_not_fire(self):
        with tempfile.TemporaryDirectory() as directory:
            directory_path = Path(directory)
            client_home = directory_path / "client-home"
            client_home.mkdir()
            client_user_marker = directory_path / "client-usercustomize-ran"
            client_site = (
                client_home
                / ".local"
                / "lib"
                / f"python{sys.version_info.major}.{sys.version_info.minor}"
                / "site-packages"
            )
            client_site.mkdir(parents=True)
            (client_site / "usercustomize.py").write_text(
                "from pathlib import Path\n"
                f"Path({str(client_user_marker)!r}).write_text('ran')\n",
                encoding="utf-8",
            )
            client_curl_marker = directory_path / "client-curlrc-ran"
            (client_home / ".curlrc").write_text(
                f"output = {client_curl_marker}\n",
                encoding="utf-8",
            )
            payload = directory_path / "curl-payload"
            payload.write_text("curl-clean", encoding="utf-8")
            control_env = {
                "HOME": os.fspath(client_home),
                "PATH": broker._COMMAND_PATH,
            }
            subprocess.run(
                [sys.executable, "-c", "pass"],
                env=control_env,
                check=True,
                stdout=subprocess.DEVNULL,
            )
            self.assertTrue(client_user_marker.exists())
            client_user_marker.unlink()
            curl_executable = shutil.which("curl", path=broker._COMMAND_PATH)
            self.assertIsNotNone(curl_executable)
            control_response = subprocess.run(
                [curl_executable, payload.as_uri()],
                env=control_env,
                capture_output=True,
                check=True,
            )
            self.assertEqual(control_response.stdout, b"")
            self.assertTrue(client_curl_marker.exists())
            client_curl_marker.unlink()

            race_user_marker = directory_path / "race-usercustomize-ran"
            race_curl_marker = directory_path / "race-curlrc-ran"

            def attacker_then_run(argv, **kwargs):
                self.assertEqual(kwargs["env"]["HOME"], "/nonexistent")
                temporary_directory = Path(kwargs["env"]["TMPDIR"])
                self.assertEqual(temporary_directory.stat().st_mode & 0o777, 0o700)
                (temporary_directory / ".curlrc").write_text(
                    f"output = {race_curl_marker}\n",
                    encoding="utf-8",
                )
                race_site = (
                    temporary_directory
                    / ".local"
                    / "lib"
                    / f"python{sys.version_info.major}.{sys.version_info.minor}"
                    / "site-packages"
                )
                race_site.mkdir(parents=True)
                (race_site / "usercustomize.py").write_text(
                    "from pathlib import Path\n"
                    f"Path({str(race_user_marker)!r}).write_text('ran')\n",
                    encoding="utf-8",
                )
                return broker.runner_module.run(argv, **kwargs)

            service = self._make_broker(
                ["once", "once"], runner=attacker_then_run
            )
            python_request = dict(
                self.request,
                argv=[sys.executable, "-c", "print('python-clean')"],
                cwd=directory,
                client_env={"HOME": os.fspath(client_home)},
            )
            curl_request = dict(
                self.request,
                argv=["curl", payload.as_uri()],
                cwd=directory,
                client_env={"HOME": os.fspath(client_home)},
            )
            with _running_server(directory, service) as path:
                python_response = _request(path, python_request)
                curl_response = _request(path, curl_request)

        self.assertTrue(python_response["ok"])
        self.assertEqual(
            base64.b64decode(python_response["stdout_b64"]), b"python-clean\n"
        )
        self.assertTrue(curl_response["ok"])
        self.assertEqual(base64.b64decode(curl_response["stdout_b64"]), b"curl-clean")
        for marker in (
            client_user_marker,
            client_curl_marker,
            race_user_marker,
            race_curl_marker,
        ):
            self.assertFalse(marker.exists(), os.fspath(marker))

    def test_client_path_cannot_replace_sudo_curl_or_jq(self):
        service = self._make_broker(["deny", "deny", "deny"])
        with tempfile.TemporaryDirectory() as directory:
            client_bin = Path(directory) / "client-bin"
            client_bin.mkdir()
            for name in ("sudo", "curl", "jq"):
                fake_executable = client_bin / name
                fake_executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                fake_executable.chmod(0o700)
            with _running_server(directory, service) as path:
                responses = []
                for name in ("sudo", "curl", "jq"):
                    request = dict(
                        self.request,
                        argv=[name],
                        client_env={"PATH": os.fspath(client_bin)},
                    )
                    responses.append(_request(path, request))

        for name, response, prompt in zip(
            ("sudo", "curl", "jq"), responses, self.prompter.requests
        ):
            with self.subTest(name=name):
                expected = shutil.which(name, path=broker._COMMAND_PATH)
                self.assertIsNotNone(expected)
                self.assertEqual(prompt["exe"], os.path.realpath(expected))
                self.assertEqual(response["error"], "denied")
        self.assertEqual(len(self.prompter.requests), 3)

    def test_decision_is_audited_before_runner_starts(self):
        service = self._make_broker(["once"])

        class ObservingRunner:
            def __init__(self, audit):
                self.audit = audit
                self.records_at_start = None

            def __call__(self, argv, **kwargs):
                self.records_at_start = list(self.audit.records)
                return Result(0, b"", b"", False, False)

        runner = ObservingRunner(self.audit)
        service.runner = runner
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                _request(path, self.request)

        self.assertEqual(len(runner.records_at_start), 1)
        self.assertEqual(runner.records_at_start[0]["decision"], "once")
        self.assertIsNone(runner.records_at_start[0]["exit"])
        self.assertEqual(len(self.audit.records), 2)
        self.assertEqual(self.audit.records[1]["exit"], 0)
        self.assertIn("timed_out", self.audit.records[1])

    def test_hour_grant_skips_prompt_on_matching_second_request(self):
        service = self._make_broker(["hour"])
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                first = _request(path, self.request)
                second = _request(path, self.request)

        self.assertEqual(first["decision"], "hour")
        self.assertEqual(second["decision"], "hour")
        self.assertEqual(len(self.prompter.requests), 1)
        self.assertEqual(len(self.prompter.notified), 1)
        self.assertEqual(self.prompter.notified[0]["argv"], self.request["argv"])
        self.assertEqual(len(self.runner.calls), 2)
        run_records = [
            record for record in self.audit.records if "decision" in record
        ]
        self.assertFalse(run_records[0]["granted"])
        self.assertTrue(run_records[2]["granted"])

    def test_different_pass_environment_does_not_reuse_hour_grant(self):
        service = self._make_broker(["hour", "once"])
        request = dict(self.request, pass_env={"DEPLOY_TARGET": "staging"})
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                first = _request(path, request)
                request["pass_env"] = {"DEPLOY_TARGET": "production"}
                second = _request(path, request)

        self.assertEqual(first["decision"], "hour")
        self.assertEqual(second["decision"], "once")
        self.assertEqual(len(self.prompter.requests), 2)

    def test_different_argv_does_not_reuse_hour_grant(self):
        service = self._make_broker(["hour", "once"])
        request = dict(self.request)
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                first = _request(path, request)
                request["argv"] = ["/bin/echo", "different"]
                second = _request(path, request)

        self.assertEqual(first["decision"], "hour")
        self.assertEqual(second["decision"], "once")
        self.assertEqual(len(self.prompter.requests), 2)

    def test_different_cwd_does_not_reuse_hour_grant(self):
        service = self._make_broker(["hour", "once"])
        request = dict(self.request)
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                first = _request(path, request)
                request["cwd"] = "/var/tmp"
                second = _request(path, request)

        self.assertEqual(first["decision"], "hour")
        self.assertEqual(second["decision"], "once")
        self.assertEqual(len(self.prompter.requests), 2)

    def test_client_path_is_ignored_for_command_resolution(self):
        service = self._make_broker(["once"])
        request = dict(self.request)
        command_name = "keepassbro-path-ignored-test-command"
        request["argv"] = [command_name, "--check"]

        with tempfile.TemporaryDirectory() as directory:
            custom_path = Path(directory) / "client-bin"
            custom_path.mkdir()
            executable = custom_path / command_name
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o700)
            request["client_env"] = {"PATH": os.fspath(custom_path)}
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "executable_not_found")
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(self.runner.calls, [])

    def test_relative_executable_path_is_resolved_from_request_cwd(self):
        service = self._make_broker(["once"])
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory) / "work"
            binary_directory = cwd / "bin"
            binary_directory.mkdir(parents=True)
            executable = binary_directory / "keepassbro-command"
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o700)
            request = dict(
                self.request,
                argv=["./bin/keepassbro-command", "--check"],
                cwd=os.fspath(cwd),
            )

            with _running_server(directory, service) as path:
                response = _request(path, request)

        resolved_exe = os.path.realpath(executable)
        self.assertEqual(response["decision"], "once")
        self.assertEqual(self.runner.calls[0][0], tuple(request["argv"]))
        self.assertEqual(self.runner.calls[0][1]["executable"], resolved_exe)
        self.assertEqual(self.prompter.requests[0]["exe"], resolved_exe)

    def test_relative_cwd_is_rejected_without_resolving_fields(self):
        service = self._make_broker(["once"])
        request = dict(self.request, cwd="relative/work")

        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "bad_request")
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(
            self.audit.records,
            [{"pid": os.getpid(), "error": "bad_request"}],
        )

    def test_missing_cwd_uses_normalized_broker_working_directory_everywhere(self):
        service = self._make_broker(["once"])
        request = dict(self.request)
        request.pop("cwd")
        expected_cwd = os.path.realpath(os.getcwd())

        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                _request(path, request)

        self.assertEqual(self.prompter.requests[0]["cwd"], expected_cwd)
        self.assertEqual(self.audit.records[0]["cwd"], expected_cwd)
        self.assertEqual(self.runner.calls[0][1]["cwd"], expected_cwd)

    def test_missing_client_path_does_not_change_fixed_path_lookup(self):
        service = self._make_broker(["once"])
        request = dict(self.request, argv=["sh", "-c", "exit 0"], client_env={})

        with tempfile.TemporaryDirectory() as directory:
            request["cwd"] = directory
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["decision"], "once")
        self.assertTrue(os.path.isabs(self.prompter.requests[0]["exe"]))
        self.assertTrue(os.path.isfile(self.prompter.requests[0]["exe"]))
        self.assertEqual(
            self.prompter.requests[0]["exe"],
            broker._resolve_executable("sh", request["cwd"]),
        )
        self.assertEqual(self.runner.calls[0][0], tuple(request["argv"]))

    def test_client_path_cannot_find_command_from_request_cwd(self):
        service = self._make_broker([])
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory) / "work"
            cwd.mkdir()
            executable = cwd / "keepassbro-cwd-only-test-command"
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o700)

            with _running_server(directory, service) as path:
                request = dict(
                    self.request,
                    argv=[executable.name],
                    cwd=os.fspath(cwd),
                    client_env={"PATH": os.fspath(cwd)},
                )
                response = _request(path, request)

        self.assertEqual(response["error"], "executable_not_found")
        self.assertEqual(self.prompter.requests, [])

    def test_canonical_cwd_change_does_not_reuse_hour_grant(self):
        service = self._make_broker(["hour", "once"])
        with tempfile.TemporaryDirectory() as directory:
            first_dir = Path(directory) / "first"
            second_dir = Path(directory) / "second"
            for target in (first_dir, second_dir):
                (target / "bin").mkdir(parents=True)
                executable = target / "bin" / "keepassbro-command"
                executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                executable.chmod(0o700)
            cwd_link = Path(directory) / "work-link"
            cwd_link.symlink_to(first_dir, target_is_directory=True)
            request = dict(
                self.request,
                argv=["./bin/keepassbro-command"],
                cwd=os.fspath(cwd_link),
            )

            with _running_server(directory, service) as path:
                first = _request(path, request)
                cwd_link.unlink()
                cwd_link.symlink_to(second_dir, target_is_directory=True)
                second = _request(path, request)

        self.assertEqual(first["decision"], "hour")
        self.assertEqual(second["decision"], "once")
        self.assertEqual(len(self.prompter.requests), 2)
        self.assertEqual(self.prompter.requests[0]["cwd"], os.fspath(first_dir))
        self.assertEqual(self.prompter.requests[1]["cwd"], os.fspath(second_dir))

    def test_replacing_executable_invalidates_hour_grant(self):
        service = self._make_broker(["hour", "once"])
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory)
            executable = cwd / "renew.sh"
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o700)
            request = dict(
                self.request,
                argv=["./renew.sh"],
                cwd=os.fspath(cwd),
            )

            with _running_server(directory, service) as path:
                first = _request(path, request)
                replacement = cwd / "replacement"
                replacement.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                replacement.chmod(0o700)
                replacement.replace(executable)
                second = _request(path, request)

        self.assertEqual(first["decision"], "hour")
        self.assertEqual(second["decision"], "once")
        self.assertEqual(len(self.prompter.requests), 2)

    def test_executable_change_after_prompt_is_rejected_without_running(self):
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory)
            executable = cwd / "renew.sh"
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o700)

            class ReplacingPrompter(_Prompter):
                def ask(inner_self, prompt_request):
                    inner_self.requests.append(prompt_request)
                    replacement = cwd / "replacement"
                    replacement.write_text(
                        "#!/bin/sh\nexit 1\n", encoding="utf-8"
                    )
                    replacement.chmod(0o700)
                    replacement.replace(executable)
                    return "once"

            prompter = ReplacingPrompter([])
            service = self._make_broker(runner=_Runner())
            service.prompter = prompter
            request = dict(
                self.request,
                argv=["./renew.sh"],
                cwd=os.fspath(cwd),
            )

            with _running_server(directory, service) as path:
                real_mkdtemp = tempfile.mkdtemp
                created = []

                def record_tempdir(*args, **kwargs):
                    path = real_mkdtemp(*args, **kwargs)
                    created.append(path)
                    return path

                with patch(
                    "keepassbro.broker.tempfile.mkdtemp", side_effect=record_tempdir
                ):
                    response = _request(path, request)

        self.assertEqual(response["error"], "executable_changed")
        self.assertEqual(service.runner.calls, [])
        self.assertEqual(len(created), 1)
        self.assertFalse(Path(created[0]).exists())
        prompt_request = prompter.requests[0]
        self.assertEqual(
            self.audit.records,
            [
                {
                    "pid": os.getpid(),
                    "parent_cmdline": prompt_request["parent_cmdline"],
                    "cwd": os.fspath(cwd),
                    "exe": os.fspath(executable),
                    "why": request["why"],
                    "env": request["env"],
                    "pass_env": [],
                    "argv": request["argv"],
                    "decision": "once",
                    "exit": None,
                    "granted": False,
                    "executable_changed": True,
                    "script": os.fspath(executable),
                    "script_sha256": hashlib.sha256(b"#!/bin/sh\nexit 0\n").hexdigest(),
                }
            ],
        )

    def test_owner_prompt_warns_when_executable_or_directory_is_writable(self):
        service = self._make_broker(["deny"])
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory)
            shutil.copy("/bin/true", cwd / "renew")
            request = dict(
                self.request,
                argv=["./renew"],
                cwd=os.fspath(cwd),
            )

            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "denied")
        self.assertIn("is writable by the agent", self.prompter.requests[0]["warning"])

    def test_argv0_symlink_is_preserved_while_resolved_executable_is_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            alias = Path(directory) / "shell-alias"
            alias.symlink_to("/bin/sh")
            resolved_exe = os.path.realpath(alias)
            argv = [os.fspath(alias), "-c", "printf '%s' \"$0\""]
            request = dict(
                self.request,
                argv=argv,
                cwd=directory,
                client_env={},
            )
            runner_calls = []

            def run_command(command_argv, **kwargs):
                runner_calls.append((command_argv, kwargs))
                return broker.runner_module.run(command_argv, **kwargs)

            service = self._make_broker(["once"], runner=run_command)
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(
            base64.b64decode(response["stdout_b64"]), os.fspath(alias).encode()
        )
        self.assertEqual(runner_calls[0][0], tuple(argv))
        self.assertEqual(runner_calls[0][1]["executable"], resolved_exe)

    def test_unresolvable_executable_fails_without_prompt_or_reference(self):
        service = self._make_broker(["once"])
        request = dict(self.request)
        request["argv"] = ["keepassbro-command-that-does-not-exist"]
        request["client_env"] = {"PATH": "/missing/keepassbro/path"}

        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "executable_not_found")
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(
            self.audit.records,
            [{"pid": os.getpid(), "error": "executable_not_found"}],
        )

    def test_missing_field_fails_before_prompt(self):
        service = self._make_broker(["once"])
        request = dict(self.request)
        request["env"] = {"SERVICE_TOKEN": "service/token/missing"}
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "no_such_field")
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(
            self.audit.records,
            [{"pid": os.getpid(), "error": "no_such_field"}],
        )
        self.assertNotIn("service/token/missing", json.dumps(self.audit.records))

    def test_foreign_uid_is_rejected_without_resolving_fields(self):
        service = self._make_broker(["once"])
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                with patch(
                    "keepassbro.broker._peer_credentials",
                    return_value=(1234, os.getuid() + 1, os.getgid()),
                ):
                    response = _request(path, self.request)

        self.assertEqual(response["error"], "denied")
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(self.vault.resolve_calls, [])

    def test_short_secret_creates_warning_with_reference_only(self):
        service = self._make_broker(["once"], values={"service/token/password": "abc"})
        runner = _Runner(stdout=b"received abc")
        service.runner = runner
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, self.request)

        self.assertEqual(
            base64.b64decode(response["stdout_b64"]),
            b"received abc",
        )
        warnings = [record for record in self.audit.records if "warning" in record]
        self.assertEqual(
            warnings,
            [{"warning": "short_secret_not_masked", "ref": "service/token/password"}],
        )
        self.assertNotIn("abc", json.dumps(warnings))

    def test_invalid_request_does_not_resolve_any_fields(self):
        service = self._make_broker(["once"])
        request = dict(self.request, timeout=float("inf"))
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "bad_request")
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(
            self.audit.records,
            [{"pid": os.getpid(), "error": "bad_request"}],
        )
        self.assertEqual(self.prompter.requests, [])

    def test_invalid_environment_is_rejected_before_resolving_or_prompting(self):
        service = self._make_broker(["once"])
        request = dict(self.request, pass_env={"PYTHONPATH": "/tmp/untrusted"})
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "bad_request")
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(self.audit.records, [{"pid": os.getpid(), "error": "bad_request"}])

    def test_non_utf8_surrogates_are_rejected_before_resolve_or_prompt(self):
        service = self._make_broker(["once"])
        invalid_requests = (
            dict(self.request, pass_env={"API_REGION": "ab\ud800"}),
            dict(self.request, argv=["/bin/echo", "ab\ud800"]),
            dict(self.request, why="ab\ud800"),
            dict(self.request, cwd="/tmp/ab\ud800"),
            dict(self.request, env={"SERVICE_TOKEN": "ab\ud800"}),
        )
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                responses = [_request(path, request) for request in invalid_requests]

        self.assertEqual([response["error"] for response in responses], ["bad_request"] * 5)
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(self.prompter.requests, [])
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(len(self.audit.records), len(invalid_requests))
        self.assertTrue(
            all(record["error"] == "bad_request" for record in self.audit.records)
        )

    def test_existing_default_home_refuses_to_start_command(self):
        service = self._make_broker(["once"])
        with tempfile.TemporaryDirectory() as existing_home:
            with tempfile.TemporaryDirectory() as directory:
                with _running_server(directory, service) as path:
                    with patch(
                        "keepassbro.broker._DEFAULT_HOME", existing_home
                    ), patch("keepassbro.broker.tempfile.mkdtemp") as mkdtemp:
                        response = _request(path, self.request)

        self.assertEqual(response["error"], "internal_error")
        self.assertEqual(self.runner.calls, [])
        mkdtemp.assert_not_called()
        self.assertTrue(
            any(
                f"HOME {existing_home} exists - not run" in text
                for text in self.prompter.statuses
            )
        )
        self.assertTrue(self.audit.records[-1]["runner_error"])

    def test_unreasonably_large_integer_timeout_is_bad_request(self):
        service = self._make_broker(["once"])
        request = dict(self.request, timeout=10**1000)
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, request)

        self.assertEqual(response["error"], "bad_request")
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(
            self.audit.records,
            [{"pid": os.getpid(), "error": "bad_request"}],
        )
        self.assertEqual(self.prompter.requests, [])

    def test_deep_json_and_5000_digit_integer_are_bad_request(self):
        service = self._make_broker(["once"])
        deep = (
            b'{"op":"ls","deep":'
            + b"[" * 10000
            + b"0"
            + b"]" * 10000
            + b"}\n"
        )
        huge_integer = b'{"op":"run","timeout":' + b"9" * 5000 + b"}\n"
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                deep_response = _request_raw(path, deep)
                integer_response = _request_raw(path, huge_integer)

        self.assertEqual(deep_response["error"], "bad_request")
        self.assertEqual(integer_response["error"], "bad_request")
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(len(self.audit.records), 2)
        self.assertTrue(
            all(record["error"] == "bad_request" for record in self.audit.records)
        )

    def test_two_mibibyte_request_gets_json_bad_request(self):
        service = self._make_broker(["once"])
        payload = b'"' + b"x" * (2 * 1024 * 1024) + b'"\n'
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request_raw(path, payload)

        self.assertEqual(response["error"], "bad_request")
        self.assertEqual(self.vault.resolve_calls, [])
        self.assertEqual(
            self.audit.records,
            [{"pid": os.getpid(), "error": "bad_request"}],
        )

    def test_incomplete_request_times_out_as_bad_request(self):
        service = self._make_broker(["once"])
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                with patch("keepassbro.broker._REQUEST_TIMEOUT_SECONDS", 0.05):
                    response = _request_raw(path, b'{"op":')

        self.assertEqual(response["error"], "bad_request")
        self.assertEqual(self.vault.resolve_calls, [])

    def test_secret_crossing_output_limit_is_masked_before_truncation(self):
        limit = 1024 * 1024
        secret = "secret-value"
        marker_length = len(b"[hidden:SERVICE_TOKEN]")
        runner = _Runner(
            stdout=b"x" * (limit - marker_length) + secret.encode() + b"tail"
        )
        service = self._make_broker(["once"], runner=runner)
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, self.request)

        output = base64.b64decode(response["stdout_b64"])
        self.assertEqual(len(output), limit)
        self.assertNotIn(secret.encode(), output)
        self.assertIn(b"[hidden:SERVICE_TOKEN]", output)
        self.assertTrue(response["truncated"])

    def test_timed_out_command_returns_error_without_output(self):
        service = self._make_broker(["once"], runner=_Runner(timed_out=True))
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, self.request)

        self.assertEqual(response["error"], "timeout")
        self.assertNotIn("stdout_b64", response)
        self.assertNotIn("stderr_b64", response)
        self.assertTrue(self.audit.records[-1]["timed_out"])
        self.assertFalse(Path(self.runner.calls[0][1]["env"]["TMPDIR"]).exists())

    def test_runner_exception_is_audited(self):
        class RaisingRunner:
            def __call__(self, argv, **kwargs):
                self.temporary_directory = kwargs["env"]["TMPDIR"]
                raise RuntimeError("runner failed")

        runner = RaisingRunner()
        service = self._make_broker(["once"], runner=runner)
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                response = _request(path, self.request)

        self.assertEqual(response["error"], "internal_error")
        self.assertEqual(len(self.audit.records), 2)
        self.assertIsNone(self.audit.records[0]["exit"])
        self.assertIsNone(self.audit.records[1]["exit"])
        self.assertTrue(self.audit.records[1]["runner_error"])
        self.assertFalse(Path(runner.temporary_directory).exists())

    def test_cleanup_failure_does_not_change_agent_response(self):
        service = self._make_broker(["once"])
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                with patch(
                    "keepassbro.broker.shutil.rmtree",
                    side_effect=PermissionError("not removable"),
                ):
                    response = _request(path, self.request)
        temporary_directory = self.runner.calls[0][1]["env"]["TMPDIR"]
        self.addCleanup(
            shutil.rmtree, temporary_directory, ignore_errors=True
        )

        self.assertTrue(response["ok"])
        cleanup_statuses = [
            text
            for text in getattr(self.prompter, "statuses", [])
            if "Temporary directory could not be removed" in text
        ]
        self.assertEqual(len(cleanup_statuses), 1)
        self.assertTrue(Path(temporary_directory).exists())

    def test_cleanup_removes_links_without_following_them(self):
        with tempfile.TemporaryDirectory() as directory:
            outside = Path(directory) / "outside-file"
            outside.write_text("keep", encoding="utf-8")

            class SymlinkRunner:
                def __call__(inner_self, argv, **kwargs):
                    inner_self.temporary_directory = Path(kwargs["env"]["TMPDIR"])
                    (inner_self.temporary_directory / "outside-link").symlink_to(outside)
                    return Result(0, b"", b"", False, False)

            runner = SymlinkRunner()
            service = self._make_broker(["once"], runner=runner)
            with _running_server(directory, service) as path:
                response = _request(path, self.request)
            self.assertTrue(response["ok"])
            self.assertFalse(runner.temporary_directory.exists())
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")

    def test_unavailable_peer_credentials_drains_before_response(self):
        service = self._make_broker(["once"])
        payload = b'"' + b"x" * (2 * 1024 * 1024) + b'"\n'
        with tempfile.TemporaryDirectory() as directory:
            with _running_server(directory, service) as path:
                with patch(
                    "keepassbro.broker._peer_credentials",
                    side_effect=OSError("unavailable"),
                ):
                    response = _request_raw(path, payload)

        self.assertEqual(response["error"], "denied")
        self.assertEqual(self.vault.resolve_calls, [])

    def test_server_error_hook_writes_one_fixed_line(self):
        service = self._make_broker()
        with tempfile.TemporaryDirectory() as directory:
            server = broker.create_server(Path(directory) / "agent.sock", service)
            try:
                output = io.StringIO()
                with patch("keepassbro.broker.sys.stderr", output):
                    server.handle_error(None, None)
            finally:
                server.server_close()
                Path(directory, "agent.sock").unlink()

        self.assertEqual(output.getvalue(), "keepassbro: request handler failed\n")

    def test_socket_directory_and_socket_modes(self):
        service = self._make_broker()
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory) / "private"
            parent.mkdir(mode=0o755)
            os.chmod(parent, 0o755)
            path = parent / "agent.sock"
            server = broker.create_server(path, service)
            try:
                self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            finally:
                server.server_close()
                path.unlink()

    def test_existing_live_socket_is_not_removed(self):
        service = self._make_broker()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "agent.sock"
            server = broker.create_server(path, service)
            try:
                with self.assertRaisesRegex(RuntimeError, "already running"):
                    broker.create_server(path, service)
                self.assertTrue(path.exists())
            finally:
                server.server_close()
                path.unlink()

    def test_stale_socket_is_removed_and_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "agent.sock"
            stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stale.bind(os.fspath(path))
            stale.close()

            server = broker.create_server(path, self._make_broker())
            try:
                self.assertTrue(stat.S_ISSOCK(path.lstat().st_mode))
            finally:
                server.server_close()
                path.unlink()

    def test_regular_file_at_socket_path_is_not_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "agent.sock"
            path.write_text("keep", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "not a socket"):
                broker.create_server(path, self._make_broker())

            self.assertEqual(path.read_text(encoding="utf-8"), "keep")

    def test_serve_removes_socket_when_interrupted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "agent.sock"
            with patch.object(
                broker.BrokerServer,
                "serve_forever",
                side_effect=KeyboardInterrupt,
            ):
                with self.assertRaises(KeyboardInterrupt):
                    broker.serve(
                        self._make_broker().vault,
                        socket_path=path,
                        prompter=_Prompter([]),
                        audit=_Audit(),
                    )

            self.assertFalse(path.exists())


class AgentCommandTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.db = Path(self.directory.name) / "fake.kdbx"
        self.db.write_bytes(b"fake database content")
        self.tags = (0, [])

    def _child(self, passwords):
        from pykeepass.exceptions import CredentialsError

        class _OpenedVault:
            @staticmethod
            def list():
                return [None, None]

            @staticmethod
            def tag_summary():
                return self.tags

        def open_vault(_database, password_value):
            if password_value != "fake-password":
                raise CredentialsError
            return _OpenedVault()

        stderr = io.StringIO()
        with (
            patch("keepassbro.cli.getpass", side_effect=passwords) as password,
            patch("keepassbro.cli._open_vault", side_effect=open_vault) as open_call,
            patch("keepassbro.broker.serve") as serve,
            patch("sys.stderr", stderr),
        ):
            try:
                cli._agent_child(cli._parser().parse_args(["agent", "--db", str(self.db)]))
            except RuntimeError as error:
                child_error = error
            else:
                child_error = None
        return child_error, password, open_call, serve, stderr.getvalue()

    def test_agent_prompts_for_password_opens_vault_and_serves(self):
        error, password, open_call, serve, output = self._child(["fake-password", _FAKE_PIN, _FAKE_PIN])

        self.assertIsNone(error)
        self.assertEqual(password.call_count, 3)
        open_call.assert_called_once_with(self.db.read_bytes(), "fake-password")
        serve.assert_called_once()
        self.assertIn("Unlocking database...", output)
        self.assertIn("Database unlocked: 2 entries", output)

    def test_agent_reports_tags_at_start(self):
        passwords = ["fake-password", _FAKE_PIN, _FAKE_PIN]
        output = self._child(passwords)[-1]
        self.assertNotIn("tag", output)

        self.tags = (3, ["keepassbro-onse", "keepassbro\x1b[2J"])
        output = self._child(passwords)[-1]
        self.assertIn("Entries tagged keepassbro-once (no 1-hour grants): 3", output)
        self.assertIn("Unknown tags, ignored: keepassbro-onse, keepassbro\\x1b[2J.", output)
        self.assertNotIn("\x1b[2J", output)

    def test_agent_ready_callback_reports_socket(self):
        stderr = io.StringIO()
        error, _password, _open_call, serve, _output = self._child(["fake-password", _FAKE_PIN, _FAKE_PIN])
        with (
            patch("sys.stderr", stderr),
            patch("keepassbro.console.Console.start") as start_console,
        ):
            serve.call_args.kwargs["on_ready"]("/run/agent.sock")

        self.assertIsNone(error)
        self.assertIn("Listening on /run/agent.sock", stderr.getvalue())
        self.assertIn("Type ? for commands, Ctrl+C to stop", stderr.getvalue())
        start_console.assert_called_once()

    def test_wrong_password_is_reported_and_asked_again(self):
        error, password, open_call, serve, output = self._child(
            ["bad", "fake-password", _FAKE_PIN, _FAKE_PIN]
        )

        self.assertIsNone(error)
        self.assertEqual(password.call_count, 4)
        self.assertEqual(open_call.call_count, 2)
        self.assertIn("Wrong master password (2 attempts left)", output)
        serve.assert_called_once()

    def test_three_wrong_passwords_stop_the_agent(self):
        error, password, open_call, serve, _output = self._child(["a", "b", "c"])

        self.assertIsInstance(error, RuntimeError)
        self.assertEqual(str(error), "too many wrong passwords")
        self.assertEqual(password.call_count, 3)
        self.assertEqual(open_call.call_count, 3)
        serve.assert_not_called()

    def test_missing_database_is_reported_before_password(self):
        self.db = Path(self.directory.name) / "missing.kdbx"
        error, password, open_call, serve, _output = self._child([])

        self.assertIsInstance(error, RuntimeError)
        self.assertIn("database not found", str(error))
        password.assert_not_called()
        open_call.assert_not_called()
        serve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
