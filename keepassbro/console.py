"""Owner commands typed in the broker terminal between questions."""

from datetime import datetime
import os
import shlex
import signal
import threading

from keepassbro import audit as audit_module
from keepassbro import term

_RECENT = 10
_PASSWORD_SECONDS = 60
_HELP = (
    ("?", "show this help"),
    ("g", "list active 1-hour grants"),
    ("r", "revoke all grants"),
    ("l", f"show the last {_RECENT} decisions"),
    ("u", "unlock after wrong PINs (asks the master password)"),
    ("q", "stop keepassbro agent"),
)
_DECISIONS = {
    "deny": ("denied", term.RED),
    "once": ("once", term.GREEN),
    "hour": ("1 hour", term.GREEN),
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
        for key, text in _HELP:
            if key == "u" and getattr(self.prompter, "phone", None) is not None:
                continue  # Without a PIN nothing gets locked.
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
                f"     {self._paint(', '.join(sorted(self._safe(f) for f in fields)), term.SOFT_YELLOW)}"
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
