"""A pseudo-terminal and the real ``keepassbro agent`` on it, for the tests."""

import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest

from keepassbro import client
from keepassbro.prompt import DECISION_TEXT, IDLE_TEXT
from tests.make_fake_db import make


PROJECT_ROOT = Path(__file__).resolve().parents[1]
PIN = "Fake-PIN-7391"
PASSWORD = "fake-master-password"
ANSWERS = "\n" + DECISION_TEXT


class Terminal:
    """A pseudo-terminal whose screen is everything read from the master."""

    def __init__(self):
        self.master, self.slave = os.openpty()
        self.input = os.fdopen(os.dup(self.slave), "rb", buffering=0)
        self.output = os.fdopen(os.dup(self.slave), "w", encoding="utf-8")
        self._data = bytearray()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self):
        while True:
            try:
                chunk = os.read(self.master, 65536)
            except OSError:
                return
            if not chunk:
                return
            self._data.extend(chunk)

    @property
    def screen(self):
        return bytes(self._data).decode("utf-8", errors="replace")

    def echo(self):
        return bool(termios.tcgetattr(self.slave)[3] & termios.ECHO)

    def type(self, text):
        os.write(self.master, text.encode("utf-8"))

    def wait(self, marker, count=1, timeout=15):
        deadline = time.monotonic() + timeout
        while self.screen.count(marker) < count:
            if time.monotonic() > deadline:
                raise AssertionError(f"terminal did not show {marker!r} x{count}")
            time.sleep(0.005)

    def close(self):
        self.input.close()
        self.output.close()
        # The reader leaves with EIO once the last slave descriptor is closed.
        os.close(self.slave)
        self._reader.join(timeout=5)
        os.close(self.master)


class AgentTerminalCase(unittest.TestCase):
    """The real ``keepassbro agent`` on its own controlling pseudo-terminal."""

    @classmethod
    def setUpClass(cls):
        # Creating a database takes seconds; each test gets a copy.
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.source = Path(directory.name) / "fake.kdbx"
        make(cls.source, PASSWORD)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.database = self.root / "fake.kdbx"
        self.log = self.root / "log.jsonl"
        self.phone_file = self.root / "phone.json"
        self.socket = self.root / "agent.sock"
        shutil.copyfile(self.source, self.database)
        self.terminal = Terminal()
        self.addCleanup(self.terminal.close)
        self.agent = None
        self.addCleanup(self._kill)

    def _launch(self, *command):
        # setsid comes from Popen; the bootstrap takes the terminal as its
        # controlling one, so getpass finds /dev/tty.
        bootstrap = (
            "import fcntl, os, sys, termios\n"
            "fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
            "os.execvp(sys.argv[1], sys.argv[1:])\n"
        )
        self.agent = subprocess.Popen(
            [sys.executable, "-c", bootstrap, *command],
            cwd=PROJECT_ROOT,
            env={
                **os.environ,
                "NO_COLOR": "1",
                "KEEPASSBRO_SOCK": str(self.socket),
                "KEEPASSBRO_LOG": str(self.log),
                "KEEPASSBRO_PHONE": str(self.phone_file),
                "PS1": "SHELL> ",
                "HISTFILE": "/dev/null",
            },
            stdin=self.terminal.slave,
            stdout=self.terminal.slave,
            stderr=self.terminal.slave,
            start_new_session=True,
        )

    def _command(self):
        return (sys.executable, "-m", "keepassbro", "agent", "--db", str(self.database))

    def _sign_in(self):
        self._launch(*self._command())
        self._type_credentials()

    def _type_credentials(self):
        for marker, answer in (
            ("KeePass master password: ", PASSWORD),
            ("PIN (", PIN),
            ("Repeat the PIN: ", PIN),
        ):
            self.terminal.wait(marker)
            self._wait_for(lambda: not self.terminal.echo())
            self.terminal.type(answer + "\n")

    def _start(self):
        self._sign_in()
        self.terminal.wait(IDLE_TEXT)

    def _wait_for(self, predicate, timeout=10):
        deadline = time.monotonic() + timeout
        while not predicate():
            if time.monotonic() > deadline:
                self.fail("condition was not reached")
            time.sleep(0.005)

    def _kill(self):
        if self.agent is None or self.agent.poll() is not None:
            return
        # Under a shell with job control the broker has its own group.
        tree = [self.agent.pid]
        for pid in tree:
            tree.extend(self._children(pid))
        for pid in reversed(tree):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.agent.wait(timeout=5)

    @staticmethod
    def _children(pid):
        try:
            path = Path(f"/proc/{pid}/task/{pid}/children")
            return [int(child) for child in path.read_text(encoding="ascii").split()]
        except OSError:
            return []

    def _child_pid(self):
        (child,) = self._children(self.agent.pid)
        return child

    def _request(self, argv=("/bin/true",)):
        """Start one client request; return its thread and response list."""
        responses = []

        def run():
            try:
                responses.append(
                    client.run(
                        "pin test",
                        {"TOKEN": "porkbun/api-key/password"},
                        list(argv),
                        socket_path=self.socket,
                    )
                )
            except client.ClientError:
                pass  # The broker was stopped while the question was open.

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, responses

    def _answer(self, count, text):
        # The grant choice is absent for some commands.
        self.terminal.wait(ANSWERS, count)
        time.sleep(0.05)
        self.terminal.type(text)

    def _finish(self, thread):
        thread.join(timeout=20)
        self.assertFalse(thread.is_alive())

    def _assert_nothing_typed_is_visible(self):
        seen = self.terminal.screen
        if self.log.exists():
            seen += self.log.read_text(encoding="utf-8")
        self.assertNotIn(PIN, seen)
        self.assertNotIn(PASSWORD, seen)
