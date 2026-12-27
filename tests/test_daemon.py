"""The service: locked at the start, unlocked and controlled from any terminal."""

import base64
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from pykeepass import PyKeePass

from keepassbro import client, daemon, owner
from tests.agent_terminal import AgentTerminalCase, PASSWORD, PROJECT_ROOT, Terminal
from tests.make_fake_db import make
from tests.test_phone import FakePhone, _URL, _free_port

_SECRET = "FAKE-porkbun-key-123456"
# The real service, but pushes go to a file and not to the internet.
_SERVICE = """
import json, sys
from keepassbro import daemon, phone
def send(subscription, key, message, seconds):
    with open(sys.argv[1], "a") as target:
        target.write(json.dumps([subscription["endpoint"], message]) + "\\n")
phone.send_push = send
daemon.LOCKED_SECONDS = float(sys.argv[2])
sys.exit(daemon.run())
"""


class DaemonCase(AgentTerminalCase):
    locked_seconds = 20

    def setUp(self):
        super().setUp()
        self.pushes = self.root / "pushes"
        self.environment = {
            **os.environ,
            "NO_COLOR": "1",
            "KEEPASSBRO_SOCK": str(self.socket),
            "KEEPASSBRO_LOG": str(self.log),
            "KEEPASSBRO_PHONE": str(self.phone_file),
        }
        self.journal = open(self.root / "journal", "w+", encoding="utf-8")
        self.addCleanup(self.journal.close)
        self.service = subprocess.Popen(
            [sys.executable, "-c", _SERVICE, str(self.pushes), str(self.locked_seconds)],
            cwd=PROJECT_ROOT,
            env=self.environment,
            stdin=subprocess.DEVNULL,
            stdout=self.journal,
            stderr=self.journal,
        )
        self.addCleanup(self._stop_service)
        self.port = _free_port()
        self._wait_for(lambda: self.status() is not None)

    def _stop_service(self):
        if self.service.poll() is None:
            self.service.terminate()
            self.service.wait(timeout=15)

    def status(self):
        if self.service.poll() is not None:
            self.journal.seek(0)
            self.fail(f"the service ended: {self.journal.read()}")
        try:
            return self.call("status")
        except (client.AgentUnavailable, client.ClientError):
            return None

    def call(self, operation, **fields):
        return client.request({"op": operation, **fields}, socket_path=self.socket)

    def unlock(self, password=PASSWORD):
        return self.call("unlock", path=str(self.database), password=password)

    def connect(self):
        """Unlock and connect a device without the command line."""
        self.assertTrue(self.unlock()["ok"])
        begun = self.call("device_begin", password=PASSWORD, url=_URL, port=self.port)
        self.assertTrue(begun["ok"], begun)
        browser = FakePhone(self.port)
        code = browser.pair()[1]["code"]
        self.assertEqual(self.call("device_candidate")["code"], code)
        self.assertEqual(
            self.call("device_accept", password=PASSWORD, code=code)["name"], "Android"
        )
        return browser

    def sent(self):
        if not self.pushes.exists():
            return []
        return [json.loads(line)[1] for line in self.pushes.read_text().splitlines()]

    def waiting(self, browser):
        found = []

        def look():
            found[:] = [browser.call("state")[1].get("waiting")]
            return found[0]

        self._wait_for(look)
        return found[0]

    def command(self, *arguments):
        """Start one command of the owner in a terminal of its own."""
        if self.agent is not None:
            self.agent.wait(timeout=20)
            self.terminal = Terminal()
            self.addCleanup(self.terminal.close)
        self._launch(sys.executable, "-m", "keepassbro", *arguments)
        return self.terminal

    def type_hidden(self, terminal, marker, text, count=1):
        terminal.wait(marker, count)
        self._wait_for(lambda: not terminal.echo())
        terminal.type(text + "\n")


class DaemonTests(DaemonCase):
    def test_the_owner_unlocks_connects_a_device_and_locks_from_terminals(self):
        self.assertTrue(self.status()["reason"].startswith(daemon.NEW))
        self.assertFalse(self.status()["suspicious"])
        terminal = self.command("unlock", str(self.database))
        self.type_hidden(terminal, "Master password: ", "wrong")
        terminal.wait("Wrong master password (2 attempts left)")
        self.type_hidden(terminal, "Master password: ", PASSWORD, 2)
        terminal.wait("Unlocked until the computer restarts.\r\n")
        # With no device the same command goes on; Enter leaves it for later.
        terminal.wait("Address of its page")
        terminal.type("\n")
        terminal.wait("Later: keepassbro devices")
        self.assertEqual(self.agent.wait(timeout=10), 0)

        terminal = self.command("devices", "--port", str(self.port))
        terminal.wait("Address of its page")
        terminal.type(_URL + "\n")
        self.type_hidden(terminal, "Master password: ", PASSWORD)
        terminal.wait(f"Open {_URL} on the new device")
        browser = FakePhone(self.port)
        code = browser.pair()[1]["code"]
        terminal.wait(f"Code: {code}")
        terminal.type("y\n")
        terminal.wait("Android connected")

        terminal = self.command("status")
        terminal.wait("Unlocked: 2 entries")
        terminal.wait("Android")
        terminal = self.command("lock")
        terminal.wait("Locked. Running commands are stopped")
        terminal = self.command("status")
        terminal.wait("Locked. You locked it. Run: keepassbro unlock")
        terminal.wait("Android")

        # The path is remembered; the device needs no second connection.
        terminal = self.command("unlock")
        terminal.wait("fake.kdbx")
        self.type_hidden(terminal, "Master password: ", PASSWORD)
        terminal.wait("Unlocked until the computer restarts")
        self.assertEqual(browser.call("state")[1]["phase"], "connected")

    def test_a_request_while_locked_calls_the_owner_and_then_asks(self):
        browser = self.connect()
        first_child = self._children(self.service.pid)
        self.assertTrue(self.call("lock")["ok"])
        self._wait_for(lambda: (self.status() or {}).get("locked") is True)
        self.assertNotEqual(self._children(self.service.pid), first_child)
        self.assertEqual(
            browser.call("state")[1], {"phase": "locked", "device": "phone"}
        )
        self.assertEqual(browser.call("pair/begin", {})[0], 409)

        thread, responses = self._request(("/bin/sh", "-c", "echo $TOKEN"))
        self._wait_for(self.sent)
        (message,) = self.sent()
        self.assertTrue(message["locked"])
        self.assertIn("wants to pin test\nYou locked it. Run: keepassbro unlock", message["text"])
        self.assertNotIn("porkbun", message["text"])
        self.assertTrue(self.unlock()["ok"])
        question = self.waiting(browser)
        self.assertEqual(browser.allow(question)[1], {"state": "allowed_once"})
        self._finish(thread)
        self.assertEqual(responses[0]["decision"], "once")
        self.assertEqual(
            base64.b64decode(responses[0]["stdout_b64"]), b"[hidden:TOKEN]\n"
        )
        self.assertEqual(self.sent()[-1]["id"], question)

        for path in self.root.iterdir():
            if path.is_file() and path != self.database:
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(PASSWORD, text, path)
                self.assertNotIn(_SECRET, text, path)
        saved = (self.root / "push.json").read_text()
        self.assertEqual((self.root / "push.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(json.loads(saved)["devices"][0]), {"name", "push"})
        self.assertNotIn(browser.cookie, saved)

    def test_a_grant_works_without_a_second_question(self):
        browser = self.connect()
        thread, responses = self._request()
        browser.allow(self.waiting(browser), "grant")
        self._finish(thread)
        thread, more = self._request()
        self._finish(thread)
        self.assertEqual([responses[0]["decision"], more[0]["decision"]], ["grant"] * 2)
        self.assertEqual(self.status()["grants"], 1)
        thread, denied = self._request(("/bin/echo",))
        browser.call("deny", {"id": self.waiting(browser)})
        self._finish(thread)
        self.assertEqual(denied[0]["error"], "denied")

    def test_without_the_password_an_agent_changes_nothing(self):
        refused = self.call("device_begin", password=PASSWORD, url=_URL, port=self.port)
        self.assertEqual(refused["error"], "locked")
        self.assertEqual(self.unlock("wrong")["error"], "wrong_password")
        browser = self.connect()
        device = self.status()["devices"][0]["id"]
        for operation, fields in (
            ("device_begin", {}),
            ("device_accept", {"code": "0000"}),
            ("device_disconnect", {"id": device}),
        ):
            with self.subTest(operation):
                reply = self.call(operation, password="wrong", **fields)
                self.assertEqual(reply["error"], "wrong_password")
                self.assertEqual(self.call(operation, **fields)["error"], "bad_request")
        self.assertEqual(FakePhone(self.port).pair()[0], 403)
        self.assertEqual(browser.call("state")[1]["phase"], "connected")
        # The code on the owner's screen decides which device is accepted.
        self.assertTrue(self.call("device_begin", password=PASSWORD)["ok"])
        code = FakePhone(self.port).pair()[1]["code"]
        other = f"{(int(code) + 1) % 10000:04}"
        self.assertFalse(self.call("device_accept", password=PASSWORD, code=other)["ok"])
        self.assertTrue(self.call("device_cancel")["ok"])
        self.assertFalse(self.call("device_accept", password=PASSWORD, code=code)["ok"])

    def test_a_changed_database_is_read_again_only_with_the_same_password(self):
        self.connect()
        database = PyKeePass(self.database, password=PASSWORD)
        database.add_entry(database.root_group, "added", "", "FAKE-added")
        database.save()
        paths = [entry["path"] for entry in self.call("ls")["entries"]]
        self.assertIn("added", paths)
        other = self.root / "other.kdbx"
        make(other, "password-of-the-agent")
        os.replace(other, self.database)
        paths = [entry["path"] for entry in self.call("ls")["entries"]]
        self.assertIn("added", paths)
        self.assertIn("does not open", self.status()["problem"])

    def test_stopping_the_service_ends_it_and_removes_the_socket(self):
        self.connect()
        self.service.send_signal(signal.SIGTERM)
        self.assertEqual(self.service.wait(timeout=15), 0)
        self.assertFalse(self.socket.exists())


class LockedTests(DaemonCase):
    locked_seconds = 0.3

    def test_a_request_that_nobody_unlocks_may_be_repeated(self):
        for reply in (
            client.run("x", {"A": "a/b/password"}, ["true"], socket_path=self.socket),
            client.ls(socket_path=self.socket),
        ):
            self.assertEqual(reply["error"], "locked")
            self.assertIn("keepassbro unlock", reply["message"])
        self.assertEqual(self.sent(), [])
        self.assertTrue(self.unlock()["ok"])
        reply = client.run("x", {"A": "a/b/password"}, ["true"], socket_path=self.socket)
        self.assertEqual(reply["error"], "no_device")

    def test_the_database_is_found_with_tab_and_a_typo_is_told_before_the_password(self):
        terminal = self.command("unlock", str(self.root / "missing.kdbx"))
        terminal.wait("No such file")
        self.assertNotIn("Master password", terminal.screen)
        self.assertEqual(self.agent.wait(timeout=10), 1)

        folder = self.root / "my keys"
        folder.mkdir()
        (folder / "notes.txt").touch()
        (folder / "work.kdbx").write_bytes(self.database.read_bytes())
        terminal = self.command("unlock")
        terminal.wait("Database file (.kdbx): ")
        terminal.type(str(self.root / "nothing") + "\n")
        terminal.wait("No such file")
        terminal.wait("Database file (.kdbx): ", 2)
        terminal.type(str(self.root / "my") + "\t\t\n")
        self.type_hidden(terminal, "Master password: ", PASSWORD)
        terminal.wait("Unlocked until the computer restarts")
        terminal.type("\n")
        self.assertEqual(self.status()["database"], str(folder / "work.kdbx"))

    def test_only_folders_and_databases_are_completed(self):
        with tempfile.TemporaryDirectory() as root:
            for name in ("a.kdbx", "a.txt", ".a.kdbx", "a\x1b.kdbx"):
                Path(root, name).touch()
            Path(root, "ab").mkdir()
            found = owner._path_matches(root + "/")
            self.assertEqual(found, [root + "/a.kdbx", root + "/ab/"])
            self.assertEqual(owner._path_matches(root + "/.a"), [root + "/.a.kdbx"])
            with patch.dict(os.environ, {"HOME": root}):
                self.assertEqual(owner._path_matches("~/a."), ["~/a.kdbx"])
            self.assertEqual(owner._path_matches(root + "/none/x"), [])

    def test_install_checks_the_file_before_it_changes_anything(self):
        with patch.object(owner, "_systemctl") as systemctl:
            with self.assertRaisesRegex(owner._Problem, "No such file"):
                owner.install(str(self.root / "missing.kdbx"))
        systemctl.assert_not_called()

    def test_wrong_files_and_paths(self):
        for path, error in (
            ("relative.kdbx", "bad_request"),
            (str(self.root / "missing.kdbx"), "no_database"),
            (str(self.root), "no_database"),
            ("/proc/self/status", "no_database"),
        ):
            with self.subTest(path):
                reply = self.call("unlock", path=path, password=PASSWORD)
                self.assertEqual(reply["error"], error)


class NoticeTests(unittest.TestCase):
    def test_a_locked_database_is_announced_at_most_every_ten_minutes(self):
        with (
            patch.object(daemon, "_read_json", return_value={"vapid": "k", "devices": [{"push": 1}]}),
            patch.object(daemon.phone_module, "send_push") as send,
            patch.object(daemon, "default_phone_path", return_value="/none/phone.json"),
        ):
            broker = daemon.DaemonBroker(daemon.RESTARTED)
            for _ in range(3):
                broker._notify_locked("Claude", "shop", "test")
            deadline = time.monotonic() + 5
            while not send.called and time.monotonic() < deadline:
                time.sleep(0.01)
            time.sleep(0.05)
            self.assertEqual(send.call_count, 1)
            broker._noticed_at -= daemon.NOTICE_SECONDS
            broker._notify_locked("Claude", "shop", "test")
            while send.call_count < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(send.call_count, 2)

    def test_a_restart_of_the_service_alone_is_called_suspicious(self):
        for uptime, reason in (("30.5 1", daemon.RESTARTED), ("9000 1", daemon.STARTED)):
            with patch.object(Path, "read_text", return_value=uptime):
                self.assertEqual(daemon._start_reason(), reason)


class UnitTests(unittest.TestCase):
    def test_paths_are_quoted_for_systemd(self):
        text = owner.unit_text('/home/a b/50% "$HOME"/keepassbro.pyz', "/usr/bin/python3")
        self.assertIn(
            'ExecStart="/usr/bin/python3" "/home/a b/50%% \\"$$HOME\\"/keepassbro.pyz" daemon\n',
            text,
        )
        with self.assertRaises(owner._Problem):
            owner.unit_text("/a\nExecStartPre=/bin/evil")

    @unittest.skipUnless(shutil.which("systemd-analyze"), "needs systemd")
    def test_systemd_accepts_the_unit(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "keepassbro.service"
            path.write_text(owner.unit_text("/bin/true", "/usr/bin/python3"))
            result = subprocess.run(
                ["systemd-analyze", "--user", "verify", "--man=no", path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual((result.returncode, result.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main()
