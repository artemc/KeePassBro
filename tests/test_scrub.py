"""``keepassbro scrub``: hiding issued secrets in other text."""

import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from keepassbro import broker, client, hook
from tests.test_broker import _Audit, _Prompter, _Runner, _Vault, _running_server


_ROOT = Path(__file__).resolve().parents[1]
_VALUE = "FAKE-issued-value-1"
_VALUES = {
    "service/token/password": _VALUE,
    "service/token/username": "FAKE-long-username",
    "service/other/password": "FAKE-never-issued",
    "service/short/password": "FAKE-11char",
}


class _Case(unittest.TestCase):
    scrub = True

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.prompter = _Prompter([])
        self.audit = _Audit()
        self.broker = broker.Broker(
            _Vault(_VALUES),
            prompter=self.prompter,
            audit=self.audit,
            runner=_Runner(stdout=b""),
            scrub=self.scrub,
        )
        server = _running_server(directory.name, self.broker)
        self.socket = os.fspath(server.__enter__())
        self.addCleanup(server.__exit__, None, None, None)
        environment = patch.dict(os.environ, {"KEEPASSBRO_SOCK": self.socket})
        environment.start()
        self.addCleanup(environment.stop)

    def _issue(self, decision="once", **env):
        self.prompter.decisions.append(decision)
        return self.broker.handle(
            {
                "op": "run",
                "why": "x",
                "env": env or {"TOKEN": "service/token/password"},
                "argv": ["true"],
                "cwd": "/",
            },
            os.getpid(),
            [],
        )

    def _scrub(self, *texts):
        return client.scrub([text.encode() for text in texts])

    def _filter(self, data, *arguments, **environment):
        return subprocess.run(
            [sys.executable, "-m", "keepassbro", "scrub", *arguments],
            input=data,
            cwd=_ROOT,
            env={**os.environ, **environment},
            capture_output=True,
            timeout=30,
        )


class BrokerTests(_Case):
    def test_only_a_secret_given_to_a_command_is_hidden(self):
        self.assertEqual(self._scrub(_VALUE)["texts"], [None])
        self.assertEqual(self._issue("deny")["error"], "denied")
        self.assertEqual(self._scrub(_VALUE)["texts"], [None])
        self.assertTrue(self._issue()["ok"])
        response = self._scrub(f"a {_VALUE} b", "clean", "FAKE-never-issued")
        self.assertEqual(response["texts"], [b"a [hidden:TOKEN] b", None, None])
        self.assertEqual(response["hidden"], ["TOKEN"])
        encoded = base64.b64encode(_VALUE.encode()).decode()
        self.assertEqual(self._scrub(encoded)["texts"], [b"[hidden:TOKEN]"])

    def test_short_values_and_user_names_stay_readable(self):
        self._issue(
            USER="service/token/username", SHORT="service/short/password"
        )
        response = self._scrub("FAKE-long-username FAKE-11char")
        self.assertEqual(response["texts"], [None])

    def test_owner_sees_the_first_hit_and_the_log_has_all_without_values(self):
        self._issue()
        statuses = len(self.prompter.statuses)
        # The real parent here is the shell that runs the tests.
        with patch.object(broker, "_parent_cmdline", return_value=["agent"]):
            for _ in range(3):
                self._scrub(_VALUE)
        shown = [s for s in self.prompter.statuses[statuses:] if "Hidden in" in s]
        self.assertEqual(len(shown), 1)
        self.assertIn("service/token/password", shown[0])
        records = [r for r in self.audit.records if r.get("op") == "scrub"]
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]["found"], ["service/token/password"])
        self.assertIs(records[0]["exposed"], False)
        self.assertEqual(records[0]["pid"], os.getpid())
        self.assertEqual(records[0]["parent_cmdline"], ["agent"])
        self.assertNotIn(_VALUE, json.dumps(self.audit.records))
        self.assertNotIn(_VALUE, "".join(self.prompter.statuses))

    def test_wrong_requests(self):
        for texts in (None, "x", [1], ["*"], ["é"], [""] * (broker.MAX_SCRUB_TEXTS + 1)):
            with self.subTest(texts=str(texts)[:20]):
                response = self.broker.handle({"op": "scrub", "texts": texts}, 1, [])
                self.assertEqual(response["error"], "bad_request")

    def test_largest_client_request_is_accepted(self):
        self.assertEqual(client.MAX_SCRUB_TEXTS, broker.MAX_SCRUB_TEXTS)
        self._issue()
        size = client.MAX_SCRUB_BYTES
        text = _VALUE + "x" * (size - len(_VALUE))
        self.assertTrue(self._scrub(text)["texts"][0].startswith(b"[hidden:TOKEN]x"))
        part = size // client.MAX_SCRUB_TEXTS
        response = self._scrub(*["y" * part] * client.MAX_SCRUB_TEXTS)
        self.assertEqual(set(response["texts"]), {None})

    def test_busy_scrub_does_not_wait_for_ever(self):
        self._issue()
        with patch.object(broker, "_SCRUB_WAIT_SECONDS", 0.05):
            with self.broker._scrub_lock:
                self.assertEqual(self._scrub("text")["error"], "busy")


class OffTests(_Case):
    scrub = False

    def test_off_by_default_and_keeps_no_values(self):
        self._issue()
        self.assertEqual(self.broker._issued, {})
        self.assertEqual(self._scrub(_VALUE)["error"], "scrub_off")
        result = self._filter(_VALUE.encode())
        self.assertEqual((result.returncode, result.stdout), (69, b""))
        self.assertIn(b"--scrub", result.stderr)
        event = {"hook_event_name": "PostToolUse", "tool_response": _VALUE}
        self.assertIsNone(hook.answer(json.dumps(event)))


class FilterTests(_Case):
    def test_filter_keeps_other_bytes(self):
        self._issue()
        data = b"\xff\x00 " + _VALUE.encode() + b"\r\nend"
        result = self._filter(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"\xff\x00 [hidden:TOKEN]\r\nend")

    def test_filter_writes_nothing_on_a_problem(self):
        for data, environment, status in (
            (b"FAKE-text", {"KEEPASSBRO_SOCK": f"{self.root}/none"}, 69),
            (b"x" * (client.MAX_SCRUB_BYTES + 1), {}, 2),
        ):
            result = self._filter(data, **environment)
            self.assertEqual((result.returncode, result.stdout), (status, b""))
            self.assertTrue(result.stderr)

    def test_full_queue_of_the_agent_is_not_a_missing_agent(self):
        path = f"{self.root}/full"
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(path)
            listener.listen(0)
            with socket.socket(socket.AF_UNIX) as waiting:
                waiting.connect(path)
                with patch.object(client, "_CONNECT_RETRY_SECONDS", 0.1):
                    with self.assertRaises(client.ClientError):
                        client.scrub([b"text"], socket_path=path)

    def test_client_gives_up_on_a_silent_agent(self):
        path = f"{self.root}/silent"
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(path)
            listener.listen()
            with patch.object(client, "_SCRUB_TIMEOUT_SECONDS", 0.2):
                with self.assertRaises(client.ClientError):
                    client.scrub([b"text"], socket_path=path)


class HookTests(_Case):
    def _answer(self, result, event="PostToolUse"):
        key = "tool_response" if event == "PostToolUse" else "error"
        return hook.answer(json.dumps({"hook_event_name": event, key: result}))

    def test_result_keeps_its_shape(self):
        self._issue()
        result = {
            "stdout": f"key={_VALUE}",
            "stderr": "",
            "interrupted": False,
            "nested": [{"text": f"{_VALUE}\n", "n": 1, "none": None}],
            "unicode": "привет \ud800 " * 3,
        }
        self.assertIsNone(self._answer({"stdout": "nothing to hide here"}))
        answer = self._answer(result)
        self.assertEqual(list(answer), ["hookSpecificOutput"])
        expected = dict(
            result,
            stdout="key=[hidden:TOKEN]",
            nested=[{"text": "[hidden:TOKEN]\n", "n": 1, "none": None}],
        )
        self.assertEqual(
            answer["hookSpecificOutput"],
            {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": expected,
                "additionalContext": answer["hookSpecificOutput"]["additionalContext"],
            },
        )
        self.assertIn(
            "in place of TOKEN", answer["hookSpecificOutput"]["additionalContext"]
        )

    def test_many_texts_take_several_requests(self):
        self._issue()
        texts = [f"{_VALUE} number {n}" for n in range(client.MAX_SCRUB_TEXTS + 5)]
        updated = self._answer(texts)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(updated[-1], f"[hidden:TOKEN] number {len(texts) - 1}")
        big = [_VALUE + letter * (client.MAX_SCRUB_BYTES // 2) for letter in "abc"]
        updated = self._answer(big)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertTrue(all(text.startswith("[hidden:TOKEN]") for text in updated))

    def test_failed_command_warns_both_sides(self):
        self._issue()
        answer = self._answer(f"Exit code 1\n{_VALUE}", "PostToolUseFailure")
        self.assertIn("change every one", answer["systemMessage"])
        self.assertIn("TOKEN", answer["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn(_VALUE, json.dumps(answer))
        self.assertIn(
            "has seen a secret, change it: service/token/password",
            self.prompter.statuses[-2],
        )
        self.assertIs(self.audit.records[-1]["exposed"], True)
        self.assertIsNone(self._answer("Exit code 1\nplain", "PostToolUseFailure"))

    def test_unchecked_text_is_reported_but_images_are_not(self):
        size = client.MAX_SCRUB_BYTES
        self.assertIsNone(self._answer({"file": {"base64": "iVBO" * size}}))
        for key in ("stdout", "data"):
            answer = self._answer({key: "two words " * (size // 10 + 1)})
            self.assertIn("too large", answer["systemMessage"])
        with patch("keepassbro.hook.client.scrub", side_effect=client.ClientError):
            answer = self._answer("text long enough")
        self.assertEqual(list(answer), ["systemMessage"])
        self.assertIn("could not be checked", answer["systemMessage"])

    def test_agent_lost_between_requests_keeps_what_was_found(self):
        self._issue()
        real = client.scrub
        big = [_VALUE + letter * (client.MAX_SCRUB_BYTES * 2 // 3) for letter in "ab"]
        off = {"ok": False, "error": "scrub_off"}
        for failure in (client.AgentUnavailable(), off):
            with patch("keepassbro.hook.client.scrub", side_effect=[real([big[0].encode()]), failure]):
                answer = self._answer(big)
            updated = answer["hookSpecificOutput"]["updatedToolOutput"]
            self.assertTrue(updated[0].startswith("[hidden:TOKEN]a"))
            self.assertIn("could not be checked", answer["systemMessage"])

    def test_dictionary_keys_are_masked(self):
        self._issue()
        updated = self._answer({_VALUE: 1})["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(updated, {"[hidden:TOKEN]": 1})

    def test_every_exposed_secret_is_named(self):
        self.broker.vault.values["service/copy/password"] = _VALUE
        self.broker.vault.values["service/dsn/password"] = f"db://u:{_VALUE}@host"
        self._issue(PASS="service/token/password", COPY="service/copy/password", DSN="service/dsn/password")
        answer = self._answer(f"db://u:{_VALUE}@host", "PostToolUseFailure")
        for name in ("PASS", "COPY", "DSN"):
            self.assertIn(name, answer["systemMessage"])
        self.assertEqual(len(self.audit.records[-1]["found"]), 3)

    def test_no_agent_changes_nothing(self):
        with patch.dict(os.environ, {"KEEPASSBRO_SOCK": f"{self.root}/none"}):
            self.assertIsNone(self._answer(f"text {_VALUE}"))

    def test_command_as_claude_code_runs_it(self):
        self._issue()
        event = {"hook_event_name": "PostToolUse", "tool_response": {"stdout": _VALUE}}
        result = self._filter(json.dumps(event).encode(), "--claude-hook")
        self.assertEqual(result.returncode, 0, result.stderr)
        updated = json.loads(result.stdout)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(updated, {"stdout": "[hidden:TOKEN]"})
        for data in (b"no json", b"[]", b'{"hook_event_name": "Stop"}'):
            result = self._filter(data, "--claude-hook")
            self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertNotIn(b"Traceback", result.stderr)


class OnceTagTests(_Case):
    def test_tagged_secret_is_asked_without_the_hour(self):
        self._issue()
        self.assertEqual(self.prompter.requests[-1]["once_only"], [])
        self.broker.vault.asks_every_time = lambda ref: ref == "service/other/password"
        self._issue(A="service/token/password", B="service/other/password")
        self.assertEqual(self.prompter.requests[-1]["once_only"], ["B"])


if __name__ == "__main__":
    unittest.main()
