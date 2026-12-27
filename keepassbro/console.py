"""Owner commands typed in the broker terminal between questions."""

from datetime import datetime
import os
import shlex
import signal
import threading
import time

from keepassbro import audit as audit_module
from keepassbro import term
from keepassbro.pairing import confirm_device

_RECENT = 10
_PASSWORD_SECONDS = 60
_PAIRING_SECONDS = 180
_HELP = (
    ("?", "show this help"),
    ("g", "list active 15-minute grants"),
    ("r", "revoke all grants"),
    ("l", f"show the last {_RECENT} decisions"),
    ("u", "unlock after wrong PINs (asks the master password)"),
    ("a", "connect one more device (asks the master password)"),
    ("d", "list or disconnect devices"),
    ("q", "stop keepassbro agent"),
)
_DECISIONS = {
    "deny": ("denied", term.RED),
    "once": ("once", term.GREEN),
    "grant": ("15 min", term.GREEN),
    "hour": ("1 hour", term.GREEN),  # Written before 1.0.0.
}


# Field of a denied record -> what ``l`` shows instead of "denied".
_DENIALS = (("prompt_timeout", "no answer"), ("bad_pin", "bad PIN"), ("locked", "locked"))


class Console:
    """Owner commands read by ``Prompter.idle_command``.

    Terminal echo is off for the whole broker run, so a known command is
    printed back by the console itself and an unknown line is never shown:
    it may be a PIN typed too late. ``verify_password(password)`` returns
    True for the right master password; ``u`` uses it to unlock approvals.
    """

    def __init__(
        self,
        prompter,
        grants,
        log_path,
        output,
        stop=None,
        verify_password=None,
        audit=None,
    ):
        self.prompter = prompter
        self.grants = grants
        self.log_path = log_path
        self.output = output
        self.stop = stop or (lambda: os.kill(os.getpid(), signal.SIGINT))
        self.verify_password = verify_password
        self.audit = audit
        self._color = term.use_color(output)
        self._commands = {
            "?": self.help,
            "g": self.show_grants,
            "r": self.revoke,
            "l": self.show_recent,
            "u": self.unlock,
            "q": self.quit,
        }
        self.phone = getattr(prompter, "phone", None)
        # Without a PIN nothing gets locked; without devices there are none.
        unused = "ad" if self.phone is None else "u"
        if self.phone is not None:
            self._commands |= {"a": self.connect_device, "d": self.show_devices}
        self._help = [row for row in _HELP if row[0] not in unused]

    def start(self):
        thread = threading.Thread(target=self._loop, daemon=True)
        thread.start()
        return thread

    def _loop(self):
        while self.prompter.idle_command(self.handle, timeout=0.2):
            pass

    def handle(self, line):
        if not line:
            return
        command = self._commands.get(line)
        if command is None:
            # Never show the line: it may be a PIN typed after a timeout.
            self._say(
                term.paint_keys(
                    "Unknown command. Type ? for help.", ("?",), self._color, term.YELLOW
                )
            )
            return
        self._say(term.status_line(">", line, term.CYAN, self._color))
        command()

    def _paint(self, text, code):
        return term.paint(text, code, self._color)

    def _say(self, text=""):
        self.output.write(f"{text}\n")

    def help(self):
        self._say("Commands (type a letter, then Enter):")
        for key, text in self._help:
            self._say(f"  {self._paint(key, term.CYAN)}  {text}")

    def show_grants(self):
        active = self.grants.active()
        if not active:
            self._say(self._paint("No active grants.", term.DIM))
            return
        self._say(f"Active grants ({len(active)}):")
        for number, (fields, argv, left) in enumerate(active, 1):
            minutes = max(int(left // 60), 1)
            self._say(
                f"  {number}. {self._paint(f'{minutes} min left', term.DIM)}  "
                f"{self._safe(shlex.join(argv))}"
            )
            self._say(
                f"     {', '.join(sorted(self._safe(f) for f in fields))}"
            )

    def revoke(self):
        count = self.grants.clear()
        self._say(self._paint(f"✓ Revoked {count} grant(s).", term.GREEN))

    def show_recent(self):
        records = audit_module.recent_decisions(self.log_path, _RECENT)
        if not records:
            self._say(self._paint("No decisions yet.", term.DIM))
            return
        self._say(f"Last {len(records)} decisions:")
        for record in records:
            text, code = _DECISIONS.get(record["decision"], (str(record["decision"]), term.DIM))
            if record.get("granted"):
                text = "auto"
            if record["decision"] == "deny":
                for field, reason in _DENIALS:
                    if record.get(field):
                        text = reason
            stamp = self._stamp(record.get("ts"))
            argv = record.get("argv")
            command = shlex.join(argv) if isinstance(argv, list) else str(argv)
            self._say(
                f"  {self._paint(stamp, term.DIM)}  "
                f"{self._paint(text.ljust(9), code)} "
                f"{self._paint('as root: ', term.RED) if record.get('root') else ''}"
                f"{self._safe(command)}"
            )

    def unlock(self):
        if not self.prompter.locked:
            self._say(self._paint("Not locked.", term.DIM))
            return
        if self.verify_password is None:
            self._status("\u2717", "Unlock is unavailable.", term.RED)
            return
        password = self.prompter.read_hidden(
            "KeePass master password: ", _PASSWORD_SECONDS
        )
        if password is None:
            self._status(
                "\u2717", "No password entered - still locked.", term.RED
            )
            return
        try:
            correct = self.verify_password(password)
        except Exception:
            correct = None
        finally:
            del password
        if correct is None:
            self._audit(event="unlock_failed")
            self._status(
                "\u2717",
                "Master password could not be checked - still locked.",
                term.RED,
            )
        elif correct:
            self.prompter.unlock()
            self._audit(event="unlock")
            self._status("\u2713", "Unlocked.", term.GREEN)
        else:
            self._audit(event="unlock_failed")
            self._status(
                "\u2717", "Wrong master password - still locked.", term.RED
            )

    def connect_device(self):
        """Requests wait meanwhile; their answer time starts when shown."""
        from keepassbro.phone import MAX_DEVICES

        if len(self.phone.names()) >= MAX_DEVICES:
            self._status(
                "\u2717", f"{MAX_DEVICES} devices are connected, disconnect one first.", term.RED
            )
            return
        self._status(
            "\u2022", f"Open {self.phone.url} on the new device. Enter: cancel.", term.CYAN
        )
        self.output.flush()
        self.phone.begin_pairing()
        try:
            deadline = time.monotonic() + _PAIRING_SECONDS
            candidate = None
            while candidate is None:
                if self.prompter.line_typed(0) or time.monotonic() >= deadline:
                    self._say(self._paint("No device connected.", term.DIM))
                    return
                candidate = self.phone.wait_candidate(0.2)
            name = confirm_device(
                self.phone,
                candidate,
                self.verify_password,
                lambda prompt: self.prompter.read_hidden(prompt, _PASSWORD_SECONDS),
                self._say,
                self._color,
            )
            if name is not None:
                self._audit(event="device_connected", device=name)
        finally:
            self.phone.end_pairing()

    def show_devices(self):
        devices = self.phone.devices()
        width = max(len(name) for _id, name, _since in devices)
        for number, (_id, name, since) in enumerate(devices, 1):
            when = self._paint(f"connected {since}", term.DIM) if since else ""
            self._say(f"  {number}. {name.ljust(width)}   {when}".rstrip())
        if len(devices) == 1:
            return
        answer = self.prompter.read_hidden(
            "  Number to disconnect, Enter to go back: ", _PASSWORD_SECONDS
        )
        if not answer:
            return
        if not answer.isdecimal() or not 1 <= int(answer) <= len(devices):
            self._status("\u2717", "No such number.", term.RED)
            return
        device_id, name, _since = devices[int(answer) - 1]
        self.phone.disconnect(device_id)
        self._audit(event="device_disconnected", device=name)
        self._status("\u2713", f"{name} disconnected", term.GREEN)

    def _status(self, mark, text, code):
        self._say(term.status_line(mark, text, code, self._color))

    def _audit(self, **record):
        if self.audit is None:
            return
        try:
            self.audit.write(**record)
        except Exception:
            self._status("\u26a0", "Audit log could not be written.", term.YELLOW)

    def quit(self):
        self.stop()

    @staticmethod
    def _stamp(value):
        try:
            return datetime.fromisoformat(value).strftime("%m-%d %H:%M")
        except (TypeError, ValueError):
            return "?".ljust(11)

    @staticmethod
    def _safe(value):
        from keepassbro.prompt import Prompter

        return Prompter._safe_text(value)
