"""How ``keepassbro agent`` stops: signals, terminal mode, running commands."""

import os
from pathlib import Path
import shlex
import signal
import sys
import termios
import textwrap
import time
import unittest

from keepassbro import cli
from tests.agent_terminal import PIN, AgentTerminalCase


class AgentStopTests(AgentTerminalCase):
    def test_terminal_mode_is_restored_however_the_agent_stops(self):
        before = termios.tcgetattr(self.terminal.slave)
        self.assertTrue(self.terminal.echo())
        for name, stop, status in (
            ("quit command", lambda: self.terminal.type("q\n"), 0),
            ("ctrl-c", lambda: self.terminal.type("\x03"), 0),
            ("ctrl-backslash", lambda: self.terminal.type("\x1c"), 131),
            ("sigterm", lambda: self.agent.send_signal(signal.SIGTERM), 143),
            ("group sigterm", lambda: os.killpg(self.agent.pid, signal.SIGTERM), 143),
            ("sighup", lambda: self.agent.send_signal(signal.SIGHUP), 129),
            ("child sigkill", lambda: os.kill(self._child_pid(), signal.SIGKILL), 137),
        ):
            with self.subTest(name):
                self._start()
                self.assertFalse(self.terminal.echo())
                stop()
                self.assertEqual(self.agent.wait(timeout=10), status)
                self.assertEqual(termios.tcgetattr(self.terminal.slave), before)
                if status != 137:
                    self.assertFalse(self.socket.exists())
                self._assert_nothing_typed_is_visible()
                self.terminal._data.clear()
                self.socket.unlink(missing_ok=True)

    def test_owner_sees_that_root_commands_may_still_run(self):
        self._command = lambda: (
            sys.executable,
            "-c",
            "import sys\n"
            "from keepassbro import broker, cli\n"
            "broker.Broker.shutdown = lambda self: True\n"
            "sys.exit(cli.main(sys.argv[1:]))\n",
            "agent",
            "--db",
            str(self.database),
        )
        for stop in (
            lambda: self.terminal.type("q\n"),
            lambda: self.agent.send_signal(signal.SIGTERM),
        ):
            self._start()
            stop()
            self.agent.wait(timeout=10)
            self.terminal.wait("Commands run as root may still be running")
            self.terminal._data.clear()

    def _launch_with_child(self, body):
        """Run the real agent wrapper around a substituted broker body."""
        self._launch(
            sys.executable,
            "-c",
            "import os, signal, sys\n"
            "from keepassbro import cli\n"
            "def term():\n"
            "    os.kill(os.getpid(), signal.SIGTERM)\n"
            "def child(_database, _scrub):\n"
            f"{textwrap.indent(textwrap.dedent(body), '    ')}\n"
            "cli._agent_child = child\n"
            "sys.exit(cli._run_agent('unused'))\n",
        )

    def test_request_error_handler_does_not_swallow_a_stop_signal(self):
        self._launch_with_child(
            """
            import socketserver
            class Server(socketserver.BaseServer):
                def get_request(self):
                    return None, None
                def process_request(self, request, address):
                    term()
                def handle_error(self, request, address):
                    print("signal swallowed", flush=True)
                def shutdown_request(self, request):
                    pass
            Server(None, None)._handle_request_noblock()
            """
        )
        self.assertEqual(self.agent.wait(timeout=10), 143)
        self.terminal.wait("keepassbro agent stopped (signal 15)")
        self.assertNotIn("signal swallowed", self.terminal.screen)

    def test_repeated_signal_does_not_interrupt_the_cleanup(self):
        self._launch_with_child(
            """
            try:
                term()
            finally:
                term()
                print("cleanup finished", flush=True)
            """
        )
        self.assertEqual(self.agent.wait(timeout=10), 143)
        self.terminal.wait("cleanup finished")
        self.terminal.wait("keepassbro agent stopped (signal 15)")

    def test_later_signal_ends_a_cleanup_blocked_by_stopped_output(self):
        before = termios.tcgetattr(self.terminal.slave)
        self._start()
        self.terminal.type("\x13")
        time.sleep(0.2)
        self.agent.send_signal(signal.SIGTERM)
        time.sleep(cli._FORCED_EXIT_SECONDS + 0.2)
        self.assertIsNone(self.agent.poll())
        self.agent.send_signal(signal.SIGTERM)
        try:
            self.assertEqual(self.agent.wait(timeout=5), 143)
        finally:
            self.terminal.type("\x11")
        self.assertEqual(termios.tcgetattr(self.terminal.slave), before)

    def _press_ctrl_c_twice(self):
        # The command ignores SIGTERM, so the cleanup takes over a second.
        self.terminal.type("\x03")
        time.sleep(0.3)
        self.terminal.type("\x03")

    def test_running_command_is_stopped_however_the_agent_stops(self):
        for name, stop, status in (
            ("sigterm", lambda: self.agent.send_signal(signal.SIGTERM), 143),
            ("sighup", lambda: os.killpg(self.agent.pid, signal.SIGHUP), 129),
            ("ctrl-c twice", self._press_ctrl_c_twice, 0),
            ("quit command", lambda: self.terminal.type("q\n"), 0),
        ):
            with self.subTest(name):
                notes = self.root / name.replace(" ", "-")
                notes.mkdir()
                self._start()
                self._request(
                    (
                        "/bin/sh",
                        "-c",
                        f"cd {shlex.quote(str(notes))}; echo $TMPDIR > dir;"
                        " setsid sh -c 'echo $$ > child; exec sleep 60' &"
                        " trap '' TERM; echo $$ > main; n=0;"
                        " while [ $n -lt 40 ]; do sleep 1; n=$((n+1)); done",
                    )
                )
                self._answer(1, "y" + PIN + "\n")
                pids = []
                for file in ("child", "main"):
                    path = notes / file
                    self._wait_for(lambda: path.exists() and path.read_text().strip())
                    pids.append(int(path.read_text()))
                stop()
                self.assertEqual(self.agent.wait(timeout=10), status)
                for pid in pids:
                    self.assertFalse(Path(f"/proc/{pid}/cwd").exists(), pid)
                self.assertFalse(Path((notes / "dir").read_text().strip()).exists())
                self.assertFalse(self.socket.exists())
                self.assertTrue(self.terminal.echo())
                self.terminal._data.clear()

    def test_unfinished_answer_does_not_reach_the_shell(self):
        for name, stop in (
            ("sigterm", lambda: self.agent.send_signal(signal.SIGTERM)),
            ("child sigkill", lambda: os.kill(self._child_pid(), signal.SIGKILL)),
        ):
            with self.subTest(name):
                self._start()
                self._request()
                self._answer(1, "y" + PIN[:5])
                time.sleep(0.1)
                stop()
                self.agent.wait(timeout=10)
                self.terminal.type("next\n")
                self.assertEqual(os.read(self.terminal.slave, 100), b"next\n")
                self.terminal._data.clear()
                self.socket.unlink(missing_ok=True)

    def test_terminal_mode_is_restored_when_serving_fails(self):
        self.socket.write_text("not a socket", encoding="utf-8")
        self._sign_in()
        self.assertEqual(self.agent.wait(timeout=10), 2)
        self.terminal.wait("socket path exists and is not a socket")
        self.assertTrue(self.terminal.echo())


if __name__ == "__main__":
    unittest.main()
