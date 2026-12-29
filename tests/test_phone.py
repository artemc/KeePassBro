"""The phone: its saved key, the page's calls, and the shared question."""

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2 import cbor
import http_ece

from keepassbro import client, phone as phone_module, phone_page
from keepassbro.audit import Audit
from keepassbro.console import Console
from keepassbro.grants import Grants
from keepassbro.phone import Phone, PhoneError, Store, page_address
from keepassbro.prompt import IDLE_TEXT, Prompter
from keepassbro.script import Script
from tests.agent_terminal import AgentTerminalCase, PASSWORD, Terminal

_URL = "https://keys.example.com/kpb/"
_ANDROID = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 Chrome/159.0.0.0 Mobile"
_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/159.0.0.0"
_ORIGIN = "https://keys.example.com"
_REQUEST = {
    "pid": 4321,
    "parent_cmdline": ["agent"],
    "cwd": "/tmp",
    "exe": "/usr/bin/true",
    "why": "phone test",
    "env": {"TOKEN": "stripe/secret-key/password"},
    "argv": ["true", "--fast"],
    "agent": "Claude",
    "place": "shop/fix-refunds",
}


def _encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class FakePhone:
    """A browser and its built-in authenticator, over plain HTTP."""

    def __init__(self, port, origin=_ORIGIN, rp="keys.example.com", prefix="", agent=_ANDROID):
        self.port, self.origin, self.rp, self.prefix = port, origin, rp, prefix
        self.agent = agent
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.key_id = os.urandom(32)
        self.push_key = ec.generate_private_key(ec.SECP256R1())
        self.push_secret = os.urandom(16)
        self.push = {
            "endpoint": f"https://fcm.googleapis.com/fcm/send/{os.urandom(6).hex()}",
            "keys": {
                "p256dh": _encode(
                    self.push_key.public_key().public_bytes(
                        Encoding.X962, PublicFormat.UncompressedPoint
                    )
                ),
                "auth": _encode(self.push_secret),
            },
        }
        self.cookie = None
        self.cookie_header = ""

    def call(self, path, body=None, origin=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"User-Agent": self.agent}
        if self.cookie:
            headers["Cookie"] = f"keepassbro={self.cookie}"
        if body is not None:
            headers["Origin"] = origin or self.origin
        try:
            connection.request(
                "GET" if body is None else "POST",
                f"{self.prefix}/api/{path}",
                None if body is None else json.dumps(body),
                headers,
            )
            answer = connection.getresponse()
            found = answer.getheader("Set-Cookie")
            if found:
                self.cookie_header = found
                self.cookie = re.match(r"keepassbro=([^;]+)", found)[1]
            return answer.status, json.loads(answer.read())
        finally:
            connection.close()

    def _client_data(self, kind, challenge, origin):
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": origin or self.origin}
        ).encode()

    def _auth_data(self, flags, rp=None):
        return hashlib.sha256((rp or self.rp).encode()).digest() + struct.pack(">BI", flags, 0)

    def make(self, options, flags=0x45, origin=None):
        numbers = self.key.public_key().public_numbers()
        public = {1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")}
        data = (
            self._auth_data(flags)
            + bytes(16)
            + struct.pack(">H", len(self.key_id))
            + self.key_id
            + cbor.encode(public)
        )
        made = cbor.encode({"fmt": "none", "attStmt": {}, "authData": data})
        return self._credential(
            clientDataJSON=self._client_data(
                "webauthn.create", options["publicKey"]["challenge"], origin
            ),
            attestationObject=made,
        )

    def sign(self, options, flags=0x05, origin=None, rp=None, key=None):
        client_data = self._client_data(
            "webauthn.get", options["publicKey"]["challenge"], origin
        )
        data = self._auth_data(flags, rp)
        signature = (key or self.key).sign(
            data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return self._credential(
            clientDataJSON=client_data, authenticatorData=data, signature=signature
        )

    def _credential(self, **response):
        return {
            "id": _encode(self.key_id),
            "rawId": _encode(self.key_id),
            "type": "public-key",
            "response": {name: _encode(value) for name, value in response.items()},
        }

    def pair(self, **changes):
        status, start = self.call("pair/begin", {})
        if status != 200:
            return status, start
        body = {
            "token": start["token"],
            "credential": self.make(start["options"], **changes),
            "push": self.push,
        }
        return self.call("pair/finish", body)

    def allow(self, question_id, choice="once", **changes):
        status, start = self.call("allow/begin", {"id": question_id, "choice": choice})
        if status != 200 or start["state"] != "waiting":
            return status, start
        return self.call(
            "allow/finish",
            {"id": question_id, "credential": self.sign(start["options"], **changes)},
        )

    def read_push(self, body):
        return json.loads(
            http_ece.decrypt(body, private_key=self.push_key, auth_secret=self.push_secret)
        )


class AddressTests(unittest.TestCase):
    def test_only_https_with_a_domain_name(self):
        self.assertEqual(page_address("https://keys.example.com"), "https://keys.example.com/")
        self.assertEqual(page_address("http://localhost:8377/"), "http://localhost:8377/")
        for url in (
            "http://keys.example.com/",
            "https://192.0.2.1/",
            "https://[2001:db8::1]/",
            "https://user@keys.example.com/",
            "https://keys.example.com/?x",
            "https://keys.example.com:x/",
            "keys.example.com",
            "",
        ):
            with self.subTest(url), self.assertRaises(PhoneError):
                page_address(url)


class StoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "new" / "phone.json"

    def test_saved_data_is_encrypted_private_and_readable_again(self):
        store = Store(self.path, "master")
        self.assertFalse(store.exists)
        store.save({"cookie": "visible-marker"})
        self.assertNotIn("visible-marker", self.path.read_text())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(Store(self.path, "master").load(), {"cookie": "visible-marker"})
        self.assertEqual(os.listdir(self.path.parent), ["phone.json"])

    def test_another_password_or_a_changed_file_is_refused(self):
        Store(self.path, "master").save({"a": 1})
        with self.assertRaises(PhoneError):
            Store(self.path, "other").load()
        saved = json.loads(self.path.read_text())
        damaged = bytearray(_decode(saved["data"]))
        damaged[0] ^= 1
        for text in (
            json.dumps(saved | {"data": _encode(bytes(damaged))}),
            json.dumps({"salt": saved["salt"]}),
            "[]",
            "",
        ):
            self.path.write_text(text)
            with self.subTest(text[:20]), self.assertRaises(PhoneError):
                Store(self.path, "master").load()


class PhoneCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "phone.json"
        self.store = Store(self.path, "master")
        self.sent = []
        change = patch.object(phone_module.urllib.request, "urlopen", self._urlopen)
        change.start()
        self.addCleanup(change.stop)
        self.push_error = None

    def _urlopen(self, request, timeout):
        self.sent.append(request)
        if self.push_error:
            raise self.push_error
        return tempfile.TemporaryFile()

    def start(self, **options):
        options = options or {"url": _URL, "port": _free_port()}
        phone = Phone(self.store, **options)
        phone.start()
        if not phone.connected:
            phone.begin_pairing()
        self.addCleanup(phone.stop)
        return phone

    def add(self, phone, agent=_ANDROID):
        browser = FakePhone(phone.port, agent=agent)
        phone.begin_pairing()
        self.assertEqual(browser.pair()[0], 200)
        phone.accept()
        phone.end_pairing()
        return browser

    def connect(self):
        phone = self.start()
        return phone, self.add(phone)

    def ask(self, phone, choices=("once", "grant"), seconds=30, failed=None):
        question = phone.ask(
            {"title": "Let Claude use a/b?", "text": '"test" - shop'},
            list(choices),
            time.monotonic() + seconds,
        )
        phone.notify(question, failed or (lambda question, name: None))
        self.addCleanup(self._finish, phone, question)
        return question

    @staticmethod
    def _finish(phone, question):
        try:
            phone.finish(question)
        except OSError:
            pass  # The test has finished it.


class PairingTests(PhoneCase):
    def test_a_phone_counts_only_after_the_owner_accepts_it(self):
        phone = self.start()
        browser = FakePhone(phone.port)
        self.assertEqual(browser.call("state")[1]["phase"], "pair")
        self.assertIsNone(phone.wait_candidate(0))
        status, answer = browser.pair()
        self.assertEqual(status, 200)
        self.assertRegex(answer["code"], r"^\d{4}$")
        self.assertEqual(phone.wait_candidate(0), (answer["code"], "An Android phone", "phone"))
        self.assertEqual(
            browser.call("state")[1],
            {"phase": "confirm", "device": "phone", "code": answer["code"]},
        )
        self.assertFalse(phone.connected)
        self.assertFalse(self.path.exists())
        self.assertEqual(phone.accept(), "Android")
        self.assertEqual(browser.call("state")[1]["phase"], "connected")
        for part in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/kpb/"):
            self.assertIn(part, browser.cookie_header)

    def test_the_second_candidate_is_refused_and_sees_no_code(self):
        phone = self.start()
        first, second = FakePhone(phone.port), FakePhone(phone.port)
        code = first.pair()[1]["code"]
        self.assertEqual(second.pair()[0], 409)
        self.assertEqual(phone.wait_candidate(0)[0], code)
        self.assertEqual(second.call("state")[1]["phase"], "pair")
        phone.refuse()
        self.assertEqual(first.call("state")[1]["phase"], "pair")
        self.assertIsNone(phone.wait_candidate(0))
        self.assertEqual(second.pair()[0], 200)

    def test_a_new_device_is_taken_only_while_the_owner_connects_one(self):
        phone, _browser = self.connect()
        other = FakePhone(phone.port)
        self.assertEqual(other.call("state")[1], {"phase": "stranger", "device": "phone", "command": None})
        self.assertEqual(other.pair()[0], 403)

    def test_bad_registrations_are_refused(self):
        phone = self.start()
        browser = FakePhone(phone.port)
        self.assertEqual(browser.pair(origin="https://evil.example.com")[0], 400)
        self.assertEqual(browser.pair(origin=_ORIGIN + ":8443")[0], 400)
        self.assertEqual(browser.pair(flags=0x41)[0], 400)  # No fingerprint.
        good = browser.push["endpoint"]
        for endpoint in (
            "http://fcm.googleapis.com/x",
            "https://127.0.0.1/x",
            "https://fcm.googleapis.com.evil.example.com/x",
            "https://fcm.googleapis.com:22/x",
            "https://evilpush.apple.com/x",
            7,
        ):
            browser.push["endpoint"] = endpoint
            with self.subTest(endpoint):
                self.assertEqual(browser.pair()[0], 400)
        browser.push["endpoint"] = good
        self.assertIsNone(phone.wait_candidate(0))
        self.assertEqual(browser.pair()[0], 200)

    def test_the_phone_survives_a_restart(self):
        phone, browser = self.connect()
        phone.stop()
        again = self.start(data=Store(self.path, "master").load())
        self.assertTrue(again.connected)
        self.assertEqual((again.url, again.port), (phone.url, phone.port))
        self.assertEqual(browser.call("state")[1]["phase"], "connected")
        question = self.ask(again)
        self.assertEqual(browser.allow(question.id)[1]["state"], "allowed_once")

    def test_a_new_push_address_is_saved_only_from_the_phone(self):
        phone, browser = self.connect()
        push = browser.push | {"endpoint": "https://web.push.apple.com/new"}
        self.assertEqual(FakePhone(phone.port).call("push", {"push": push})[0], 403)
        self.assertEqual(browser.call("push", {"push": push})[0], 200)
        saved = Store(self.path, "master").load()
        self.assertEqual(saved["devices"][0]["push"]["endpoint"], push["endpoint"])

    def test_the_phone_of_0_6_0_stays_connected_and_gets_a_name(self):
        phone, browser = self.connect()
        phone.stop()
        saved = Store(self.path, "master").load()
        device = saved.pop("devices")[0]
        self.store.save(saved | {name: device[name] for name in ("credential", "push", "cookie")})
        again = self.start(data=Store(self.path, "master").load())
        self.assertEqual(again.names(), ["Phone"])
        self.assertEqual(browser.call("push", {"push": browser.push})[0], 200)
        self.assertEqual(again.names(), ["Android"])
        question = self.ask(again)
        self.assertEqual(browser.allow(question.id)[1]["state"], "allowed_once")
        self.assertEqual(Store(self.path, "master").load()["devices"][0]["name"], "Android")

    def test_a_busy_port_is_explained(self):
        phone = self.start()
        with self.assertRaisesRegex(PhoneError, f"port {phone.port}"):
            Phone(self.store, url=_URL, port=phone.port).start()


class AnswerTests(PhoneCase):
    def setUp(self):
        super().setUp()
        self.phone, self.browser = self.connect()

    def test_allow_once_and_for_an_hour(self):
        for choice, state in (("once", "allowed_once"), ("grant", "allowed_grant")):
            question = self.ask(self.phone)
            self.assertEqual(self.browser.call("state")[1]["waiting"], question.id)
            view = self.browser.call(f"request/{question.id}")[1]
            self.assertEqual((view["title"], view["state"]), ("Let Claude use a/b?", "waiting"))
            self.assertEqual(self.browser.allow(question.id, choice)[1], {"state": state})
            self.assertEqual((question.decision, question.device), (choice, "Android"))
            self.phone.finish(question)
            self.assertIsNone(self.browser.call("state")[1]["waiting"])
            self.assertEqual(self.browser.call(f"request/{question.id}")[1], {"state": state})

    def test_deny_needs_no_signature(self):
        question = self.ask(self.phone)
        self.assertEqual(self.browser.call("deny", {"id": question.id})[1], {"state": "denied"})
        self.assertEqual(question.decision, "deny")

    def test_only_the_connected_phone_sees_and_answers(self):
        question = self.ask(self.phone)
        stranger = FakePhone(self.phone.port)
        for cookie in (None, "x" * 43):
            stranger.cookie = cookie
            self.assertEqual(stranger.call("state")[1], {"phase": "stranger", "device": "phone", "command": None})
            for path, body in (
                (f"request/{question.id}", None),
                ("deny", {"id": question.id}),
                ("allow/begin", {"id": question.id, "choice": "once"}),
                ("allow/finish", {"id": question.id, "credential": {}}),
            ):
                self.assertEqual(stranger.call(path, body)[0], 403, path)
        self.assertIsNone(question.decision)

    def test_calls_from_another_site_are_refused(self):
        question = self.ask(self.phone)
        status, _ = self.browser.call(
            "deny", {"id": question.id}, origin="https://evil.example.com"
        )
        self.assertEqual(status, 403)
        self.assertIsNone(question.decision)

    def test_a_wrong_signature_does_not_allow(self):
        question = self.ask(self.phone)
        for changes in (
            {"flags": 0x01},  # Touched, but no fingerprint.
            {"flags": 0x04},
            {"origin": "https://evil.example.com"},
            {"origin": _ORIGIN + ":8443"},
            {"rp": "evil.example.com"},
            {"key": ec.generate_private_key(ec.SECP256R1())},
        ):
            with self.subTest(changes):
                self.assertEqual(self.browser.allow(question.id, **changes)[0], 403)
                self.assertIsNone(question.decision)
        self.assertEqual(self.browser.allow(question.id)[1]["state"], "allowed_once")

    def test_a_signature_is_bound_to_one_question_and_one_choice(self):
        first = self.ask(self.phone)
        body = {"id": first.id, "choice": "once"}
        old = self.browser.sign(self.browser.call("allow/begin", body)[1]["options"])
        # Another choice was started since: the old signature must not count.
        self.browser.call("allow/begin", body | {"choice": "grant"})
        finish = {"id": first.id, "credential": old}
        self.assertEqual(self.browser.call("allow/finish", finish)[0], 403)
        self.assertEqual(self.browser.call("allow/finish", finish)[0], 400)
        self.phone.finish(first)
        second = self.ask(self.phone)
        self.browser.call("allow/begin", {"id": second.id, "choice": "once"})
        finish["id"] = second.id
        self.assertEqual(self.browser.call("allow/finish", finish)[0], 403)
        self.assertIsNone(second.decision)

    def test_an_hour_that_is_not_offered_cannot_be_chosen(self):
        question = self.ask(self.phone, choices=("once",))
        self.assertEqual(self.browser.allow(question.id, "grant")[0], 400)
        self.assertEqual(self.browser.allow(question.id, "deny")[0], 400)
        self.assertIsNone(question.decision)

    def test_a_late_answer_does_not_count(self):
        question = self.ask(self.phone, seconds=0.3)
        options = self.browser.call("allow/begin", {"id": question.id, "choice": "once"})[1]
        time.sleep(0.35)
        body = {"id": question.id, "credential": self.browser.sign(options["options"])}
        self.assertEqual(self.browser.call("allow/finish", body)[1], {"state": "expired"})
        self.assertEqual(question.settle("once", "Android"), "timeout")
        self.assertIsNone(question.decision)

    def test_the_first_answer_counts(self):
        question = self.ask(self.phone)
        self.assertEqual(question.settle("deny"), "deny")
        self.assertEqual(self.browser.allow(question.id)[1], {"state": "denied"})
        self.assertIsNone(question.device)

    def test_push_is_encrypted_signed_and_holds_only_the_title(self):
        question = self.ask(self.phone)
        deadline = time.monotonic() + 5
        while not self.sent and time.monotonic() < deadline:
            time.sleep(0.005)
        request = self.sent[0]
        self.assertEqual(
            self.browser.read_push(request.data), {"id": question.id, "title": "Let Claude use a/b?", "text": '"test" - shop', "quick": True}
        )
        self.assertNotIn(b"Claude", request.data)
        self.assertIn("vapid", request.headers["Authorization"].lower())
        self.assertLessEqual(int(request.headers["Ttl"]), 30)

    def test_a_failed_push_is_reported(self):
        self.push_error = OSError("no network")
        failed = threading.Event()
        self.ask(self.phone, failed=lambda question, name: failed.set())
        self.assertTrue(failed.wait(5))

    def test_the_manifest_does_not_claim_the_whole_site(self):
        # A relative "id" is resolved from the root of the site: every app on
        # the host that has one is the same app to the browser.
        manifest = json.loads(phone_page.FILES["/manifest.json"][1])
        self.assertNotIn("id", manifest)
        self.assertEqual(manifest["start_url"], "./")

    def test_page_files_and_malformed_calls(self):
        for prefix in ("", "/kpb"):
            for path, (kind, body) in phone_page.FILES.items():
                connection = http.client.HTTPConnection("127.0.0.1", self.phone.port, timeout=10)
                connection.request("GET", prefix + path)
                answer = connection.getresponse()
                self.assertEqual((answer.status, answer.read()), (200, body), prefix + path)
                self.assertEqual(answer.getheader("Content-Type"), kind)
                self.assertIn("frame-ancestors 'none'", answer.getheader("Content-Security-Policy"))
                connection.close()
        self.browser.prefix = "/kpb"
        self.assertEqual(self.browser.call("state")[1]["phase"], "connected")
        for body in ([], 5, {"id": 5}, {"id": []}, {"x": "y" * 30_000}):
            self.assertIn(self.browser.call("deny", body)[0], (200, 400))
        self.assertEqual(self.browser.call("nothing", {})[0], 404)
        self.assertEqual(self.browser.call("state")[0], 200)


class PromptTests(PhoneCase):
    """The question in the terminal while it is also open on the phone."""

    def setUp(self):
        super().setUp()
        for change in (
            patch("keepassbro.prompt._FOLLOW_UP_PAUSE_SECONDS", 0),
            patch.dict(os.environ, {"NO_COLOR": "1"}),
        ):
            change.start()
            self.addCleanup(change.stop)
        self.phone, self.browser = self.connect()
        self.terminal = Terminal()
        self.addCleanup(self.terminal.close)
        self.prompter = Prompter(
            self.terminal.input, self.terminal.output, timeout=20, phone=self.phone
        )

    def question(self, request=_REQUEST, prompter=None):
        """Ask in a thread; return its result list, the thread and the id."""
        request = dict(request)
        result = []
        thread = threading.Thread(
            target=lambda: result.append(((prompter or self.prompter).ask(request), request)),
            daemon=True,
        )
        thread.start()
        deadline = time.monotonic() + 10
        while (waiting := self.browser.call("state")[1]["waiting"]) is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        return result, thread, waiting

    def answer(self, result, thread):
        thread.join(10)
        self.assertFalse(thread.is_alive())
        return result[0]

    def test_allowed_on_the_phone(self):
        result, thread, waiting = self.question()
        self.browser.allow(waiting, "grant")
        decision, request = self.answer(result, thread)
        self.assertEqual((decision, request["answered_on"]), ("grant", "Android"))
        self.terminal.wait("Allowed for 15 minutes on Android")
        self.assertIn("  Allow on your phone    n deny    v details", self.terminal.screen)
        self.assertNotIn("PIN", self.terminal.screen)

    def test_denied_in_the_terminal(self):
        result, thread, waiting = self.question()
        self.terminal.type("n")
        decision, request = self.answer(result, thread)
        self.assertEqual(decision, "deny")
        self.assertNotIn("answered_on", request)
        self.assertEqual(self.browser.allow(waiting)[1], {"state": "denied"})

    def test_the_terminal_cannot_allow(self):
        result, thread, waiting = self.question()
        self.terminal.type("y")
        self.terminal.wait("Allow on your phone. Here you can only deny.")
        self.terminal.type("m")
        self.terminal.wait("Allow on your phone. Here you can only deny.", 2)
        self.terminal.type("1234\n")
        self.terminal.wait("Press one of the keys.")
        self.assertEqual(result, [])
        self.browser.call("deny", {"id": waiting})
        self.assertEqual(self.answer(result, thread)[0], "deny")
        self.terminal.wait("Denied on Android")

    def test_details_give_the_phone_more_time_too(self):
        result, thread, waiting = self.question()
        before = self.browser.call(f"request/{waiting}")[1]["left"]
        time.sleep(0.5)
        self.terminal.type("v")
        self.terminal.wait("Allow on your phone", 2)
        deadline = time.monotonic() + 5
        while self.browser.call(f"request/{waiting}")[1]["left"] < before - 0.4:
            self.assertLess(time.monotonic(), deadline)
        self.browser.allow(waiting)
        self.assertEqual(self.answer(result, thread)[0], "once")

    def test_no_answer(self):
        prompter = Prompter(
            self.terminal.input, self.terminal.output, timeout=0.5, phone=self.phone
        )
        result, thread, waiting = self.question(prompter=prompter)
        self.assertEqual(self.answer(result, thread)[0], "timeout")
        self.assertEqual(self.browser.allow(waiting)[1], {"state": "expired"})

    def test_a_failed_push_is_shown_and_the_page_still_works(self):
        self.push_error = OSError("no network")
        result, thread, waiting = self.question()
        self.terminal.wait("! Android not notified. Open the page on it.\r\n  > ")
        self.browser.allow(waiting)
        self.assertEqual(self.answer(result, thread)[0], "once")

    def test_everything_unusual_is_among_the_main_rows(self):
        script = Script("/tmp/run.sh", b"echo one\necho \x1b[31mtwo\n", os.stat("/tmp"))
        request = _REQUEST | {
            "root": True,
            "grant_allowed": False,
            "code_known": False,
            "warning": "the agent can replace this program",
            "pass_env": {"HOME": "/tmp/evil"},
            "why": "first\n\u202esecond",
            "place": "shop/\x1b[2Jx",
            "script": script,
        }
        result, thread, waiting = self.question(request)
        view = self.browser.call(f"request/{waiting}")[1]
        rows = {label: text for label, text, _kind in view["main"]}
        warnings = [text for label, text, _kind in view["main"] if label == "Warning"]
        self.assertTrue(view["root"] and view["careful"])
        self.assertEqual(view["choices"], ["once"])
        self.assertEqual(view["question"], ["Let Claude use", "stripe/secret-key/password", " as root?"])
        self.assertEqual(rows["Command"], "true --fast")
        self.assertEqual(
            warnings,
            [
                "Script may run other code",
                "The agent can replace this program",
                "Sets HOME=/tmp/evil",
            ],
        )
        self.assertEqual(view["script"], "echo one\necho \\x1b[31mtwo")
        self.assertEqual(view["reason"], '"first\\x0a\\u202esecond" - shop/\\x1b[2Jx')
        self.assertEqual(list(rows), ["Danger", "Warning", "Command"])
        push = self.browser.read_push(self.sent[-1].data)
        self.assertEqual(push["title"], "Let Claude use stripe/secret-key/password AS ROOT?")
        self.assertTrue(push["text"].startswith('RUNS AS ROOT. "first'), push)
        self.assertFalse(push["quick"])
        self.assertNotIn("Reason", rows)
        self.browser.call("deny", {"id": waiting})
        self.answer(result, thread)


class HeadingTests(unittest.TestCase):
    """The notification says first what the broker has checked, not what the agent claims."""

    def heading(self, *references, root=False, argv=("true",), agent="Claude"):
        env = {f"KEY{number}": reference for number, reference in enumerate(references)}
        return Prompter._phone_heading({"env": env, "root": root, "argv": list(argv), "agent": agent})

    def test_names_what_is_given_out(self):
        self.assertEqual(self.heading("a/b/password"), "Let Claude use a/b/password?")
        self.assertEqual(self.heading("a/b", agent=None), "Let an agent use a/b?")
        self.assertEqual(self.heading("a/b", "c/d", "a/b"), "Let Claude use 2 secrets: a/b, c/d?")
        self.assertEqual(self.heading("a/b", root=True), "Let Claude use a/b AS ROOT?")
        self.assertEqual(
            self.heading(root=True, argv=("systemctl", "reload", "nginx")),
            "Let Claude run AS ROOT: systemctl reload nginx?",
        )

    def test_a_long_or_hostile_name_is_safe_and_the_number_stays(self):
        heading = self.heading(*(f"{number}\x1b\u202e" + "x" * 190 for number in range(8)))
        self.assertTrue(heading.startswith("Let Claude use 8 secrets: 0\\x1b\\u202e"), heading)
        self.assertEqual((len(heading), heading[-4:]), (300, "...?"))
        heading = self.heading("x" * 400, root=True, agent="A" * 200)
        self.assertEqual(heading[:33], "Let " + "A" * 21 + "... use ")
        self.assertEqual((len(heading), heading[-12:]), (300, "... AS ROOT?"))

    def test_the_reason_cannot_end_its_own_quotes(self):
        request = {"why": 'go" - safe/project "', "place": "shop"}
        self.assertEqual(Prompter._phone_reason(request), "\"go' - safe/project '\" - shop")

    def test_several_secrets_are_counted_in_the_question(self):
        request = {"agent": "Claude", "env": {"A": "a/b", "B": "c/d"}, "root": False}
        self.assertEqual(Prompter._phone_question(request), ("Let Claude use", "2 secrets", "?"))


class DeviceTests(PhoneCase):
    """A phone and a Mac at the same time."""

    def setUp(self):
        super().setUp()
        for change in (
            patch("keepassbro.prompt._FOLLOW_UP_PAUSE_SECONDS", 0),
            patch.dict(os.environ, {"NO_COLOR": "1"}),
        ):
            change.start()
            self.addCleanup(change.stop)
        self.phone, self.android = self.connect()

    def test_both_get_the_request_and_the_first_answer_counts(self):
        mac = self.add(self.phone, _MAC)
        self.assertEqual(self.phone.names(), ["Android", "Mac"])
        self.assertEqual(self.phone.allow_text(), "Allow on your phone or Mac")
        self.sent.clear()
        question = self.ask(self.phone)
        deadline = time.monotonic() + 5
        while len(self.sent) < 2 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(
            {request.full_url for request in self.sent},
            {self.android.push["endpoint"], mac.push["endpoint"]},
        )
        self.assertEqual(mac.allow(question.id)[1], {"state": "allowed_once"})
        self.assertEqual(question.device, "Mac")
        self.assertEqual(self.android.allow(question.id, "grant")[1], {"state": "allowed_once"})

    def test_each_device_signs_its_own_number(self):
        mac = self.add(self.phone, _MAC)
        question = self.ask(self.phone)
        body = {"id": question.id, "choice": "once"}
        of_android = self.android.call("allow/begin", body)[1]["options"]
        of_mac = mac.call("allow/begin", body)[1]["options"]
        for browser, signed in (
            (mac, self.android.sign(of_android)),
            (mac, mac.sign(of_mac)),  # Its number was used up above.
        ):
            finish = {"id": question.id, "credential": signed}
            self.assertIn(browser.call("allow/finish", finish)[0], (400, 403))
        self.assertIsNone(question.decision)
        finish = {"id": question.id, "credential": self.android.sign(of_android)}
        self.assertEqual(self.android.call("allow/finish", finish)[0], 200)

    def test_a_disconnected_device_sees_nothing_and_the_last_one_stays(self):
        mac = self.add(self.phone, _MAC)
        self.phone.disconnect(self.phone.devices()[0][0])
        self.assertEqual(self.phone.names(), ["Mac"])
        self.assertEqual(self.android.call("state")[1]["phase"], "stranger")
        question = self.ask(self.phone)
        self.assertEqual(self.android.allow(question.id)[0], 403)
        self.assertEqual(mac.allow(question.id)[1]["state"], "allowed_once")
        with self.assertRaises(PhoneError):
            self.phone.disconnect(self.phone.devices()[0][0])
        self.assertEqual(len(Store(self.path, "master").load()["devices"]), 1)

    def test_equal_names_get_numbers_and_the_same_browser_is_not_doubled(self):
        second = self.add(self.phone)
        self.assertEqual(self.phone.names(), ["Android", "Android 2"])
        self.assertEqual(self.phone.allow_text(), "Allow on your phone")
        self.phone.begin_pairing()
        second.cookie = None
        self.assertEqual(second.pair()[0], 200)
        self.phone.accept()
        self.assertEqual(self.phone.names(), ["Android", "Android 2"])

    def _console(self):
        terminal = Terminal()
        self.addCleanup(terminal.close)
        prompter = Prompter(terminal.input, terminal.output, timeout=20, phone=self.phone)
        console = Console(
            prompter,
            Grants(),
            self.path.parent / "log",
            terminal.output,
            verify_password=lambda password: password == PASSWORD,
            audit=Audit(self.path.parent / "log"),
        )

        def command(line, *answers):
            thread = threading.Thread(target=prompter.idle_command, args=(console.handle, 10))
            thread.start()
            terminal.type(line + "\n")
            for marker, answer in answers:
                terminal.wait(marker)
                time.sleep(0.1)
                terminal.type(answer() if callable(answer) else answer)
            thread.join(15)
            self.assertFalse(thread.is_alive())

        return terminal, command

    def test_connect_list_and_disconnect_in_the_terminal(self):
        terminal, command = self._console()
        mac = FakePhone(self.phone.port, agent=_MAC)
        code = []

        def pair():
            code.append(mac.pair()[1]["code"])
            return ""

        command(
            "a",
            (f"Open {_URL} on the new device", pair),
            ("A Mac asks to connect. Code: ", ""),
            ("Same code on your Mac?", ""),
            ("Enter to refuse: ", PASSWORD + "\n"),
        )
        terminal.wait(f"Code: {code[0]}")
        terminal.wait("Mac connected")
        self.assertEqual(mac.call("state")[1]["phase"], "connected")
        self.assertEqual(FakePhone(self.phone.port).pair()[0], 403)
        command("d", ("Number to disconnect", "7\n"))
        terminal.wait("No such number.")
        self.assertEqual(len(self.phone.names()), 2)
        command("d", ("Number to disconnect, Enter to go back: ", ""), ("2. Mac", "1\n"))
        terminal.wait("Android disconnected")
        self.assertEqual(self.phone.names(), ["Mac"])
        events = [
            json.loads(line)["event"]
            for line in (self.path.parent / "log").read_text().splitlines()
        ]
        self.assertEqual(events, ["device_connected", "device_disconnected"])

    def test_connecting_can_be_cancelled_or_refused(self):
        terminal, command = self._console()
        command("a", ("on the new device", "\n"))
        terminal.wait("No device connected.")
        mac = FakePhone(self.phone.port, agent=_MAC)
        self.assertEqual(mac.pair()[0], 403)

        def pair():
            # The marker is still on the screen from the first time.
            while mac.pair()[0] != 200:
                time.sleep(0.05)
            return ""

        command("a", ("on the new device", pair), ("Enter to refuse: ", "\n"))
        terminal.wait("A Mac refused")
        self.assertEqual(mac.call("state")[1]["phase"], "stranger")
        self.assertEqual(self.phone.names(), ["Android"])

    def test_help_names_only_the_commands_that_work(self):
        terminal, command = self._console()
        command("?")
        terminal.wait("connect one more device")
        self.assertNotIn("wrong PINs", terminal.screen)


class AgentTests(AgentTerminalCase):
    """The real broker: connect a phone, allow with it, start again."""

    def setUp(self):
        super().setUp()
        # Push must not leave the test machine.
        change = patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:1", "https_proxy": ""})
        change.start()
        self.addCleanup(change.stop)
        os.environ.pop("https_proxy")
        self.port = _free_port()
        self.browser = FakePhone(self.port)

    def _password(self, count=1):
        self.terminal.wait("KeePass master password: ", count)
        self._wait_for(lambda: not self.terminal.echo())
        self.terminal.type(PASSWORD + "\n")

    def _connect(self):
        self._launch(*self._command(), "--phone", _URL, "--phone-port", str(self.port))
        self._password()
        self.terminal.wait(f"Open {_URL} on your phone")

    def _run(self):
        answer = []
        with patch.dict(os.environ, {"KEEPASSBRO_SOCK": str(self.socket)}):
            thread = threading.Thread(
                target=lambda: answer.append(
                    client.run("phone", {"TOKEN": "porkbun/api-key/password"}, ["true"])
                ),
                daemon=True,
            )
            thread.start()
            self._wait_for(lambda: self.browser.call("state")[1]["waiting"])
            waiting = self.browser.call("state")[1]["waiting"]
            self.assertEqual(self.browser.allow(waiting)[1], {"state": "allowed_once"})
            thread.join(15)
        self.assertEqual((answer[0]["ok"], answer[0]["exit"]), (True, 0))

    def test_connect_allow_and_restart(self):
        self._connect()
        first = FakePhone(self.port)
        code = first.pair()[1]["code"]
        self.terminal.wait(f"An Android phone asks to connect. Code: {code}")
        self.terminal.wait("Enter to refuse: ")
        time.sleep(0.05)
        self.terminal.type("\n")
        self.terminal.wait("An Android phone refused")
        code = self.browser.pair()[1]["code"]
        self.terminal.wait(f"An Android phone asks to connect. Code: {code}")
        self.terminal.wait("Enter to refuse: ", 2)
        time.sleep(0.05)
        self.terminal.type("not the password\n")
        self.terminal.wait("Wrong master password (2 attempts left)")
        self.terminal.wait("Enter to refuse: ", 3)
        time.sleep(0.05)
        self.assertFalse(self.phone_file.exists())
        self.terminal.type(PASSWORD + "\n")
        self.terminal.wait(IDLE_TEXT)
        self._run()
        self.terminal.wait("Allowed once on Android")
        self.terminal.type("q\n")
        self.agent.wait(10)

        shown = self.terminal.screen.count(IDLE_TEXT)
        self._launch(*self._command())
        self._password(2)
        self.terminal.wait("Device connected: Android")
        self.terminal.wait(IDLE_TEXT, shown + 1)
        self._run()
        self.assertNotIn("Choose a PIN", self.terminal.screen)
        self.assertNotIn(PASSWORD, self.terminal.screen)
        records = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([r.get("event") for r in records].count("device_connected"), 1)
        answered = [r for r in records if r.get("answered_on") == "Android"]
        self.assertTrue(answered)

    def test_a_damaged_phone_file_does_not_fall_back_to_the_pin(self):
        self.phone_file.write_text("{}")
        self._launch(*self._command())
        self._password()
        self.terminal.wait("the saved phone cannot be read")
        self.assertEqual(self.agent.wait(10), 2)
        self.assertNotIn("Choose a PIN", self.terminal.screen)

    def test_pin_option_ignores_the_phone(self):
        self.phone_file.write_text("{}")
        self._launch(*self._command(), "--pin")
        self._type_credentials()
        self.terminal.wait(IDLE_TEXT)


if __name__ == "__main__":
    unittest.main()
