"""What the owner types into ``keepassbro agent`` stays hidden and in order."""

import base64
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import termios
import time
import unittest
from unittest.mock import patch

from keepassbro.prompt import IDLE_TEXT
from tests.agent_terminal import PASSWORD, PIN, AgentTerminalCase
from tests.make_fake_db import make


class AgentInputTests(AgentTerminalCase):
    def test_owner_session_shows_and_logs_no_typed_secret(self):
        self._start()
        self.assertFalse(self.terminal.echo())
        self.terminal.type("y" + PIN + "\n")
        self.terminal.wait("Unknown command.")

        responses = []
        for request, last in enumerate((PIN, "third-typo")):
            thread, response = self._request()
            self._answer(request + 1, "y")
            for number, answer in enumerate(("typo-1", "typo-2", last), 1):
                self.terminal.wait("PIN to allow once", 3 * request + number)
                self.terminal.type(answer + "\n")
            self._finish(thread)
            responses += response

        self.assertTrue(responses[0]["ok"])
        self.assertEqual(responses[1]["error"], "denied")
        self.assertIs(json.loads(self.log.read_text().splitlines()[-1])["bad_pin"], True)
        self.assertFalse(self.terminal.echo())
        self._assert_nothing_typed_is_visible()

    def test_replaced_database_file_does_not_unlock_approvals(self):
        self._start()
        for request in range(3):
            thread, response = self._request()
            self._answer(request + 1, "yzzzz\nzzzz\nzzzz\n")
            self._finish(thread)
            self.assertEqual(response[0]["error"], "denied")
        self.terminal.wait("Approvals locked after wrong PINs")
        original = self.database.read_bytes()
        self.database.unlink()
        make(self.database, "agent-password")

        prompt = "KeePass master password: "
        self.terminal.type("u\n")
        self.terminal.wait(prompt, 2)
        time.sleep(0.05)
        self.terminal.type("agent-password\n")
        self.terminal.wait("Wrong master password - approvals stay locked.")
        self.assertNotEqual(self.database.read_bytes(), original)

        # A line typed before the password question is not taken for an answer.
        self.terminal.type("u\nearly-line\n")
        self.terminal.wait(prompt, 3)
        time.sleep(0.05)
        self.terminal.type(PASSWORD + "\n")
        self.terminal.wait("Approvals unlocked.")
        self.assertEqual(self.terminal.screen.count("Wrong master password"), 1)
        self.assertNotIn("early-line", self.terminal.screen)
        self.assertNotIn("agent-password", self.terminal.screen)
        self._assert_nothing_typed_is_visible()

    def test_title_is_set_while_running_and_restored_on_every_exit(self):
        with patch.dict(os.environ, {"TERM": "xterm"}):
            self._start()
        self.assertTrue(self.terminal.screen.startswith("\x1b[22;0t"))
        self.terminal.wait("\x1b]0;KeePassBro\x1b\\")
        thread, _ = self._request()
        self.terminal.wait("[?] KeePassBro")
        # Even a killed broker process leaves the title restored.
        os.kill(self._child_pid(), signal.SIGKILL)
        self.agent.wait(timeout=10)
        self._finish(thread)
        self.terminal.wait("\x1b]0;\x1b\\\x1b[23;0t")
        self.assertTrue(self.terminal.screen.endswith("\x1b[23;0t"))

    def test_echo_is_off_from_the_first_prompt(self):
        self._launch(*self._command())
        self.terminal.wait("KeePass master password: ")
        self.assertFalse(self.terminal.echo())
        self.terminal.type(PASSWORD + "\n")
        self.terminal.wait("Unlocking database...")
        self.assertFalse(self.terminal.echo())
        self.terminal.type("too-early\n")
        for marker in ("Approval PIN (", "Repeat the PIN: "):
            self.terminal.wait(marker)
            self.assertFalse(self.terminal.echo())
            self.terminal.type(PIN + "\n")
        self.terminal.wait(IDLE_TEXT)
        mode = termios.tcgetattr(self.terminal.slave)
        self.assertFalse(mode[3] & termios.ECHO)
        self.assertEqual(mode[6][termios.VEOF], b"\0")
        self.assertNotIn("too-early", self.terminal.screen)

    def test_approved_command_does_not_ignore_quit(self):
        self._start()
        thread, response = self._request(
            ("/bin/grep", "SigIgn", "/proc/self/status")
        )
        self._answer(1, "y" + PIN + "\n")
        self._finish(thread)
        ignored = int(base64.b64decode(response[0]["stdout_b64"]).split()[1], 16)
        for signum in (signal.SIGQUIT, signal.SIGCONT, signal.SIGTERM):
            self.assertFalse(ignored & 1 << (signum - 1), signum)

    def _start_in_shell(self):
        self._launch("bash", "--norc", "--noprofile", "-i")
        self.terminal.wait("SHELL> ")
        self.terminal.type(shlex.join(self._command()) + "\n")
        self._type_credentials()
        self.terminal.wait(IDLE_TEXT)

    def _stop_and(self, command, stops=1):
        """Press Ctrl+Z, then type ``command`` at the shell prompt."""
        self.terminal.type("\x1a")
        self.terminal.wait("Stopped", stops)
        self.terminal.wait("SHELL> ", stops + 1)
        time.sleep(0.2)
        self.terminal.type(command + "\n")

    @unittest.skipUnless(shutil.which("bash"), "needs bash job control")
    def test_echo_is_off_after_stop_and_foreground(self):
        self._start_in_shell()
        self._stop_and("fg")
        self._wait_for(lambda: not self.terminal.echo())
        time.sleep(0.3)
        self.assertFalse(self.terminal.echo())
        self.terminal.type("y" + PIN + "\n")
        self.terminal.wait("Unknown command.")

        thread, response = self._request()
        self._answer(1, "y" + PIN[:5])
        time.sleep(0.1)
        self._stop_and("fg", 2)
        self._wait_for(lambda: not self.terminal.echo())
        time.sleep(0.3)
        self.assertFalse(self.terminal.echo())
        self.terminal.type(PIN + "\n")
        self._finish(thread)
        self.assertTrue(response[0]["ok"])
        self._assert_nothing_typed_is_visible()

        self.terminal.type("q\n")
        self.terminal.wait("keepassbro agent stopped")
        self.terminal.wait("SHELL> ", 4)
        self.terminal.type("stty -a\n")
        self.terminal.wait(" echo ")
        self.assertIn("eof = ^D", self.terminal.screen)

    @unittest.skipUnless(shutil.which("bash"), "needs bash job control")
    def test_background_job_stops_until_foreground_and_can_be_killed(self):
        self._start_in_shell()
        self._stop_and("bg")
        # It must not run while the shell shows what is typed.
        (agent,) = self._children(self.agent.pid)
        (broker_pid,) = self._children(agent)
        self._wait_for(lambda: self._stopped(broker_pid))
        time.sleep(0.3)
        self.assertTrue(self._stopped(broker_pid))
        self.terminal.type("fg\n")
        self._wait_for(lambda: not self.terminal.echo())
        time.sleep(0.3)
        self.assertFalse(self.terminal.echo())
        self.terminal.type("g\n")
        self.terminal.wait("No active grants.")

        shown = self.terminal.screen.count("SHELL> ")
        self.terminal.type("\x1a")
        self.terminal.wait("SHELL> ", shown + 1)
        time.sleep(0.2)
        self.terminal.type("kill %1\n")
        self._wait_for(lambda: agent not in self._children(self.agent.pid))
        self.assertFalse(Path(f"/proc/{broker_pid}").exists())
        self.assertFalse(self.socket.exists())
        self.terminal.type("stty -a\n")
        self.terminal.wait(" echo ")

    @staticmethod
    def _stopped(pid):
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        return stat.rsplit(")", 1)[1].split()[0] == "T"


if __name__ == "__main__":
    unittest.main()
