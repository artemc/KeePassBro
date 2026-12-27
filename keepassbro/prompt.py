"""Interactive approval prompts for secret requests."""

from datetime import datetime
import hashlib
import hmac
import os
import re
import pwd
import select
import shlex
import shutil
import threading
import termios
import time
import unicodedata

from keepassbro import term
from keepassbro.term import BOLD as _BOLD, CYAN as _CYAN, DIM as _DIM
from keepassbro.term import GREEN as _GREEN, RED as _RED
from keepassbro.term import SOFT_YELLOW as _SOFT_YELLOW
from keepassbro.term import YELLOW as _YELLOW, hidden_input, paint, paint_keys
from keepassbro.term import status_line
from keepassbro.term import set_title, use_color


_TIMEOUT = object()
_MAX_ANSWER_BYTES = 64
_MAX_PASSWORD_BYTES = 4096
PIN_MIN_LENGTH = 4
PIN_MAX_LENGTH = 32
_PIN_SALT_BYTES = 16
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}
MAX_PIN_ATTEMPTS = 3
LOCK_AFTER_BAD_PIN_REQUESTS = 3
# A question shown this soon after the previous one may meet an answer meant
# for that one, so input is ignored for the pause before it can be answered.
_FOLLOW_UP_SECONDS = 3
_FOLLOW_UP_PAUSE_SECONDS = 1.5
_LINE_SECONDS = 5
_REJECTION_STATUS_SECONDS = 5
_MAX_PENDING_DISPLAY_EVENTS = 50
_MAX_WIDTH = 72
_LABEL_WIDTH = 8  # In the question; the details have longer labels.
_DETAILS_LABEL_WIDTH = 11
_MAX_REASON_ROWS = 4
_MAX_ASKED = 100

IDLE_TITLE = "KeePassBro"
# Plain ASCII, so that every font can show it.
QUESTION_TITLES = ("[?] KeePassBro", "[ ] KeePassBro")
_BLINK_SECONDS = 1
IDLE_TEXT = "Waiting for requests. Type ? for commands, Ctrl+C to stop."
IDLE_KEYS = ("?", "Ctrl+C")
LOCKED_TEXT = "locked after wrong PINs - type u to unlock"
_PIN_PROMPTS = {
    "once": "PIN to allow once (n: deny): ",
    "hour": "PIN to allow for 1 HOUR (n: deny): ",
}
# After a wrong key, typing is ignored until Enter or a pause this long, so
# that the rest of a word or an escape sequence is not taken for a choice.
_WRONG_KEY_SECONDS = 0.5
# More hints could be used to push the question off the screen.
_MAX_HINTS = 5
_OWNER_HOME = pwd.getpwuid(os.getuid()).pw_dir
MAX_SCRIPT_ROWS = 400
MAX_VIEW_EXTENSIONS = 3
_MAX_PHONE_FIELD = 2000
# A push message holds about 4 KB; one character may take 12 bytes of it.
_MAX_PHONE_TITLE = 300
_MAX_PHONE_SCRIPT = 100_000
DECISION_TEXT = "  > "

_CHOICES = (("n", "deny"), ("y", "allow once"))
_HOUR_CHOICE = ("h", "allow for 1 hour")
_VIEW_CHOICE = ("v", "details")


_OUTCOMES = {
    "deny": ("\u2717 denied", _RED),
    "once": ("\u2713 allowed once", _GREEN),
    "hour": ("\u2713 allowed for 1 hour", _GREEN),
    "timeout": ("\u2717 timed out - denied", _RED),
    "bad_pin": ("\u2717 wrong PIN - denied", _RED),
}


def _age_text(seconds):
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= size:
            return f"{int(seconds // size)} {unit}"
    return f"{int(seconds)} s"


def valid_pin(value):
    """Return True for 4-32 printable ASCII characters without spaces."""
    return (
        isinstance(value, str)
        and PIN_MIN_LENGTH <= len(value) <= PIN_MAX_LENGTH
        and all("\x21" <= char <= "\x7e" for char in value)
    )


class Pin:
    """The owner's approval PIN, kept in memory only as salt and scrypt hash.

    Neither the PIN nor a candidate ever appears in ``repr`` or in an
    exception message.
    """

    __slots__ = ("_salt", "_digest")

    def __init__(self, value):
        if not valid_pin(value):
            raise ValueError(
                f"PIN must be {PIN_MIN_LENGTH}-{PIN_MAX_LENGTH} printable ASCII "
                "characters without spaces"
            )
        self._salt = os.urandom(_PIN_SALT_BYTES)
        self._digest = self._hash(value)

    def _hash(self, value):
        return hashlib.scrypt(value.encode("ascii"), salt=self._salt, **_SCRYPT)

    def matches(self, candidate):
        """Compare ``candidate`` with the PIN in constant time."""
        if not valid_pin(candidate):
            return False
        return hmac.compare_digest(self._hash(candidate), self._digest)

    def __repr__(self):
        return "Pin(<hidden>)"


class Prompter:
    """Ask the owner to deny, allow once, or allow for an hour.

    ``request`` is a mapping containing ``pid``, ``parent_cmdline`` (an argv
    sequence or an already formatted string), ``cwd``, ``exe`` (the resolved
    executable path), ``why``, ``env`` (the requested variable-to-reference
    mapping), ``pass_env`` (the explicitly forwarded environment variables),
    ``argv`` (the exact command argument vector), and an optional
    ``request_number`` used to label the prompt and its status lines. Optional
    ``agent`` and ``place`` say in the header who asks and from where. An
    optional ``script`` (a ``keepassbro.script.Script``) is described in the
    question and shown in full by the answer ``v``. Content other than that
    approved last time for the same path is marked. ``hour_allowed=False``
    takes the hour choice away because of the command, ``once_only``
    (names of secrets) because the owner tagged their entries in KeePass.

    The owner presses one key, which is shown: ``n`` denies at once, ``y``
    (once) and ``h`` (an hour) ask for the PIN on a hidden line that names the
    choice. Another process can type into the terminal, so a choice may only be
    lowered: ``y`` or ``n`` on the PIN line replaces ``h``, but ``h`` is refused
    after ``y``. Without ``pin`` nothing can be approved. A wrong PIN is a
    wrong attempt; after ``MAX_PIN_ATTEMPTS`` in one
    request it is denied as ``bad_pin``. ``LOCK_AFTER_BAD_PIN_REQUESTS`` such
    requests in a row lock approvals until ``unlock``. Wrong attempts are
    summed across requests and only a correct PIN resets the sum, so stopping
    short of the limit with ``n`` or a timeout does not give free guesses.
    The typed PIN is never written to the output, a log or an exception.

    With ``phone`` (a connected ``keepassbro.phone.Phone``) each question is
    also open on its devices, and only they can allow: the terminal can deny
    and show details. The first answer counts. ``ask`` then sets
    ``answered_on`` in ``request`` to the name of the device that answered.
    """

    def __init__(self, input, output, timeout=120, pin=None, phone=None):
        if timeout < 0:
            raise ValueError("timeout must be non-negative")
        self.input = input
        self.output = output
        self.timeout = timeout
        self.pin = pin
        self.phone = phone
        self._question = None  # The one open on the phone.
        self._lock_state = threading.Lock()
        self._locked = False
        self._wrong_attempts = 0
        self._last_question_ended_at = None
        # Script path -> SHA-256 approved last; read and set only while the
        # question lock is held, so queued requests see earlier answers.
        self._approved_scripts = {}
        self._lock = threading.Lock()
        self._display_lock = threading.Lock()
        self._interaction_active = False
        self._pending_display = []
        self._pending_display_overflow = 0
        self._last_display_was_idle = False
        self._last_rejection_line_at = None
        self._rejection_batch = None
        self._rejection_timer = None
        self._count = 0
        self._asked = {}  # Number of a recent question -> its time on the screen.
        self._color = self._use_color(output)

    @property
    def locked(self):
        """True while approvals are closed after wrong PINs."""
        with self._lock_state:
            return self._locked

    def unlock(self):
        """Open approvals again and reset the count of wrong attempts."""
        with self._lock_state:
            self._locked = False
            self._wrong_attempts = 0

    def _wrong_attempt(self, attempts):
        """Count one wrong line; return True when the request must end."""
        with self._lock_state:
            self._wrong_attempts += 1
            limit = MAX_PIN_ATTEMPTS * LOCK_AFTER_BAD_PIN_REQUESTS
            self._locked = self._wrong_attempts >= limit
            return self._locked or attempts >= MAX_PIN_ATTEMPTS

    @staticmethod
    def _choice(text):
        """Return the choice key in ``text``, or None.

        The same key in another layout is not accepted: the PIN would then be
        typed wrong too, and out of sight. A capital letter is, because it is
        shown as typed and so gives Caps Lock away.
        """
        key = text.strip()
        key = key.lower() if key.isascii() else key
        return key if key in ("n", "y", "h", "v") else None

    def ask(self, request):
        """Return ``deny``, ``once``, ``hour``, ``timeout``, ``bad_pin`` or ``locked``.

        ``locked`` means approvals were closed before this question could be
        shown; the question is then not shown at all.
        """
        with self._lock:
            if self.locked:
                return "locked"
            self._count += 1
            request_number = request.get("request_number", self._count)
            prompt_request = dict(request)
            prompt_request["request_number"] = request_number
            script = prompt_request.get("script")
            if script is not None:
                approved = self._approved_scripts.get(script.path, script.digest)
                prompt_request["script_changed"] = approved != script.digest
            outcome = None
            question = None
            with hidden_input(self.input, keys=True):
                try:
                    rendered = self._render(prompt_request)
                    body, decision_line = rendered.rsplit("\n", 1)
                    hour_allowed = self._hour_offered(prompt_request)
                    with self._display_lock:
                        self._interaction_active = True
                        self.output.write(body + "\n")
                        self.output.flush()
                    self._pause_after_previous_question()
                    with self._display_lock:
                        self.output.write(decision_line)
                        if self.output.isatty():
                            # The terminal decides whether this is a sound, a
                            # notification or nothing.
                            self.output.write("\a")
                        self.output.flush()

                    self._flush_pending_input()
                    deadline = time.monotonic() + self.timeout
                    if self.phone is not None:
                        question = self.phone.ask(
                            self._phone_view(prompt_request),
                            ["once", "hour"] if hour_allowed else ["once"],
                            deadline,
                        )
                        # Before the push: its failure is shown only for the
                        # question that is open.
                        self._question = question
                        self.phone.notify(question, self._phone_failed)
                    attempts = 0
                    extensions = 0

                    choice = None
                    once_chosen = False
                    hints = 0

                    while True:
                        if choice is None:
                            key = self._read_choice(deadline)
                        else:
                            key = self._read_answer(deadline, blink=True)
                        if key is _TIMEOUT:
                            # Or the phone has answered.
                            outcome = self._settle(question, "timeout")
                            if script is not None and outcome in ("once", "hour"):
                                self._approved_scripts[script.path] = script.digest
                            return outcome
                        if key is None:
                            return self._settle(question, "deny")
                        if choice is not None and not key.strip():
                            continue  # Enter pressed after the choice key.
                        candidate = key
                        key = self._choice(key)
                        if key == "n":
                            self._write_answer(candidate.strip())
                            outcome = self._settle(question, "deny")
                            return outcome
                        if key == "v":
                            # Anyone who can type here can ask for this, so
                            # it needs no PIN and extends the time only a few
                            # times.
                            with self._display_lock:
                                self.output.write("v\n" + self._render_details(prompt_request))
                                self.output.write(rendered)
                                self.output.flush()
                            self._flush_pending_input()
                            choice = None
                            if extensions < MAX_VIEW_EXTENSIONS:
                                extensions += 1
                                deadline = time.monotonic() + self.timeout
                                if question is not None:
                                    question.deadline = deadline
                            continue
                        problem = None
                        wrong_pin = False
                        if question is not None and key in ("y", "h"):
                            problem = f"{self.phone.allow_text()}. Here you can only deny."
                        elif key == "y" and choice != "once":
                            choice = "once"
                            once_chosen = True
                        elif key == "y":
                            problem = "Already chosen."
                        elif key == "h" and not hour_allowed:
                            problem = "h is not available here."
                        elif key == "h" and once_chosen:
                            problem = "h is not available after y."
                        elif key == "h" and choice != "hour":
                            choice = "hour"
                        elif key == "h":
                            problem = "Already chosen."
                        elif choice is None and not candidate.isascii():
                            problem = "Wrong key: check the keyboard layout."
                        elif choice is None:
                            problem = "Press one of the keys."
                        elif not candidate.isascii():
                            # Never a PIN, so it tells nothing about it.
                            problem = "Check the keyboard layout."
                        elif self.pin is not None and self.pin.matches(candidate):
                            self.unlock()
                            if script is not None:
                                self._approved_scripts[script.path] = script.digest
                            outcome = choice
                            return choice
                        else:
                            attempts += 1
                            if self._wrong_attempt(attempts):
                                outcome = "bad_pin"
                                return "bad_pin"
                            wrong_pin = True
                            left = MAX_PIN_ATTEMPTS - attempts
                            problem = f"Wrong PIN ({left} attempts left)."
                        if problem is None:
                            self._write_answer(candidate.strip())
                        elif not wrong_pin:
                            hints += 1
                            if hints > _MAX_HINTS:
                                continue
                        line = "\n"
                        if problem:
                            shown = paint_keys(problem, ("h", "y"), self._color, _YELLOW)
                            line += f"  {shown}\n"
                        if choice is None:
                            line += DECISION_TEXT
                        else:
                            line += f"  {self._pin_prompt(choice)}"
                        self._write_answer(line)
                finally:
                    device = None if question is None else question.device
                    if device:
                        request["answered_on"] = device
                    with self._display_lock:
                        self._question = None
                        if outcome is not None:
                            self._write_outcome(outcome, device)
                            if outcome == "bad_pin" and self.locked:
                                self._write_locked_notice()
                        set_title(self.output, IDLE_TITLE)
                        self._last_question_ended_at = time.monotonic()
                        self._interaction_active = False
                        self._flush_pending_display()
                    if question is not None:
                        self.phone.finish(question)

    @staticmethod
    def _settle(question, decision):
        """Return ``decision``, or the answer the phone gave before it."""
        return decision if question is None else question.settle(decision)

    def _phone_failed(self, question, name):
        """Tell the owner that no message will reach the device."""
        with self._display_lock:
            if self._question is not question or question.decision is not None:
                return
            text = f"{name} not notified. Open the page on it."
            line = status_line("!", text, _YELLOW, self._color)
            self.output.write(f"\n  {line}\n{DECISION_TEXT}")
            self.output.flush()

    def _pin_prompt(self, choice):
        return paint_keys(_PIN_PROMPTS[choice], ("n",), self._color)

    def _write_answer(self, text):
        with self._display_lock:
            self.output.write(text)
            self.output.flush()

    def _pause_after_previous_question(self):
        """Let an answer meant for the previous question run out unread.

        The caller flushes input after the pause, unfinished line included,
        and only then starts the answer timeout.
        """
        ended_at = self._last_question_ended_at
        if ended_at is None or _FOLLOW_UP_PAUSE_SECONDS <= 0:
            return
        if time.monotonic() - ended_at >= _FOLLOW_UP_SECONDS:
            return
        line = status_line(
            "!",
            "This is a new request. Check it; typing is ignored for "
            f"{_FOLLOW_UP_PAUSE_SECONDS:g}s.",
            _YELLOW,
            self._color,
        )
        with self._display_lock:
            self.output.write(f"  {line}\n")
            self.output.flush()
        time.sleep(_FOLLOW_UP_PAUSE_SECONDS)

    def _write_locked_notice(self):
        line = status_line(
            "!",
            paint_keys("Locked after wrong PINs. Type u to unlock.", ("u",), self._color),
            _RED,
            self._color,
        )
        self.output.write(f"  {line}\n")
        self.output.flush()

    def read_hidden(self, prompt, timeout):
        """Show ``prompt`` and read one line with echo off.

        Call only from an ``idle_command`` handler, which holds the prompt
        lock. Returns the line, or None on timeout or end of input.
        """
        with hidden_input(self.input):
            self.output.write(prompt)
            self.output.flush()
            self._flush_pending_input()
            line = self._read_answer(
                time.monotonic() + timeout, max_bytes=_MAX_PASSWORD_BYTES
            )
            self.output.write("\n")
            self.output.flush()
        if line is _TIMEOUT:
            return None
        return line

    def line_typed(self, timeout):
        """Wait for Enter; call only from an ``idle_command`` handler."""
        if not select.select([self.input.fileno()], [], [], timeout)[0]:
            return False
        self._read_answer(time.monotonic() + _LINE_SECONDS)
        return True

    def notify_granted(self, request):
        """Show one dim line for a run approved by an existing hour grant."""
        stamp = datetime.now().strftime("%H:%M:%S")
        names = ", ".join(
            self._safe_text(name)
            for name in (*request["env"], *request.get("pass_env", {}))
        )
        argv = self._safe_text(shlex.join(request["argv"]))
        line = f"{stamp} auto-allowed (1h grant) [{names}]: {argv}"
        self._submit_display(("grant", line))

    def status(self, symbol, text, code, urgent=False):
        """Show one progress line for the request that is being handled.

        An ``urgent`` line is kept even if too many lines wait for a question
        to end; the caller limits the number of such lines.
        """
        event = ("status", symbol, self._safe_text(text), code)
        with self._display_lock:
            if urgent and self._interaction_active:
                self._pending_display.append(event)
            else:
                self._submit_display_locked(event)

    def rejected(self, request_number, message):
        """Show rate-limited status for a request rejected without a question."""
        stamp = datetime.now().strftime("%H:%M:%S")
        event = (
            "status",
            "!",
            f"#{request_number} {stamp} {self._safe_text(message)}",
            _DIM,
        )
        with self._display_lock:
            now = time.monotonic()
            if (
                self._last_rejection_line_at is None
                or now - self._last_rejection_line_at >= _REJECTION_STATUS_SECONDS
            ):
                if self._rejection_batch is not None:
                    self._flush_rejection_batch_locked(now)
                if (
                    self._last_rejection_line_at is None
                    or now - self._last_rejection_line_at >= _REJECTION_STATUS_SECONDS
                ):
                    self._last_rejection_line_at = now
                    self._submit_display_locked(event)
                else:
                    self._start_rejection_batch_locked(now)
            else:
                if self._rejection_batch is None:
                    self._start_rejection_batch_locked(now)
                else:
                    self._rejection_batch["count"] += 1
            self._submit_display_locked(("idle", None))

    def _start_rejection_batch_locked(self, now):
        batch = {"count": 1}
        self._rejection_batch = batch
        if self._interaction_active:
            self._submit_before_trailing_idle_locked(("rejection_summary", batch))
        self._schedule_rejection_flush_locked(
            self._last_rejection_line_at + _REJECTION_STATUS_SECONDS
        )

    def idle(self, request_number=None):
        """Close the current request block and show that the broker is idle."""
        self._submit_display(("idle", request_number))

    def idle_command(self, handler, timeout):
        """Read one owner command line while no question is shown.

        Waits up to ``timeout`` seconds. The line is passed to ``handler``
        with the prompt lock held, so its output cannot interleave with a
        question. Returns False once input reaches EOF, otherwise True.
        """
        with self._lock:
            with self._display_lock:
                self._interaction_active = True
            try:
                fd = self.input.fileno()
                readable, _, _ = select.select([fd], [], [], timeout)
                if not readable:
                    return True
                line = self._read_answer(time.monotonic() + _LINE_SECONDS)
                if line is None:
                    return False
                if line is _TIMEOUT:
                    return True
                handler(line.strip())
                self.output.flush()
                return True
            finally:
                with self._display_lock:
                    self._interaction_active = False
                    self._flush_pending_display()

    def _write_outcome(self, outcome, device=None):
        # Echo is off, so the owner's Enter did not move to a new line.
        text, code = _OUTCOMES[outcome]
        mark, text = text.split(" ", 1)
        if device:
            text += f" on {device}"
        line = status_line(mark, text, code, self._color)
        self.output.write(f"\n  {line}\n")
        self.output.flush()

    def _submit_display(self, event):
        with self._display_lock:
            self._submit_display_locked(event)

    def _submit_display_locked(self, event):
        if event[0] == "idle":
            if self._interaction_active:
                if self._pending_display and self._pending_display[-1][0] == "idle":
                    return
            elif self._last_display_was_idle:
                return

        if self._interaction_active:
            if len(self._pending_display) < _MAX_PENDING_DISPLAY_EVENTS:
                self._pending_display.append(event)
            else:
                self._pending_display_overflow += 1
        else:
            self._write_display(event)

    def _submit_before_trailing_idle_locked(self, event):
        if (
            self._interaction_active
            and self._pending_display
            and self._pending_display[-1][0] == "idle"
        ):
            trailing_idle = self._pending_display.pop()
            if len(self._pending_display) <= _MAX_PENDING_DISPLAY_EVENTS - 2:
                self._pending_display.append(event)
            else:
                self._pending_display_overflow += 1
            self._pending_display.append(trailing_idle)
        else:
            self._submit_display_locked(event)

    def _schedule_rejection_flush_locked(self, deadline):
        if self._rejection_timer is not None:
            self._rejection_timer.cancel()
        timer = threading.Timer(
            max(0, deadline - time.monotonic()), self._flush_rejection_batch
        )
        timer.daemon = True
        self._rejection_timer = timer
        timer.start()

    def _flush_rejection_batch(self):
        with self._display_lock:
            if self._rejection_batch is None:
                return
            now = time.monotonic()
            deadline = self._last_rejection_line_at + _REJECTION_STATUS_SECONDS
            if now < deadline:
                self._schedule_rejection_flush_locked(deadline)
                return
            self._flush_rejection_batch_locked(now)

    def _flush_rejection_batch_locked(self, now):
        batch = self._rejection_batch
        if batch is None:
            return
        event = ("rejection_summary", batch)
        queued = any(
            pending_event[0] == "rejection_summary" and pending_event[1] is batch
            for pending_event in self._pending_display
        )
        if not queued:
            if self._interaction_active:
                self._submit_before_trailing_idle_locked(event)
            else:
                self._write_display(event)
        self._rejection_batch = None
        self._last_rejection_line_at = now
        if self._rejection_timer is not None:
            self._rejection_timer.cancel()
            self._rejection_timer = None

    def _flush_pending_display(self):
        batch = self._rejection_batch
        if batch is not None and not any(
            event[0] == "rejection_summary" and event[1] is batch
            for event in self._pending_display
        ):
            summary = ("rejection_summary", batch)
            if self._pending_display and self._pending_display[-1][0] == "idle":
                trailing_idle = self._pending_display.pop()
                if len(self._pending_display) <= _MAX_PENDING_DISPLAY_EVENTS - 2:
                    self._pending_display.append(summary)
                else:
                    self._pending_display_overflow += 1
                self._pending_display.append(trailing_idle)
            elif len(self._pending_display) < _MAX_PENDING_DISPLAY_EVENTS:
                self._pending_display.append(summary)
            else:
                self._pending_display_overflow += 1
        pending = self._pending_display
        self._pending_display = []
        for event in pending:
            self._write_display(event)
        overflow = self._pending_display_overflow
        self._pending_display_overflow = 0
        if overflow:
            self._write_display(
                ("status", "!", f"{overflow} more status lines - see log", _DIM)
            )
        if self._rejection_batch is not None:
            self._rejection_batch = None
            self._last_rejection_line_at = time.monotonic()
            if self._rejection_timer is not None:
                self._rejection_timer.cancel()
                self._rejection_timer = None

    def _write_display(self, event):
        if event[0] == "status":
            _, symbol, text, code = event
            if re.match(r"#\d+ ", text):
                request_number, detail = text.split(" ", 1)
                if detail.endswith(LOCKED_TEXT):
                    detail = detail.removesuffix(LOCKED_TEXT) + paint_keys(
                        LOCKED_TEXT, ("u",), self._color
                    )
                line = status_line(symbol, detail, code, self._color)
                self.output.write(f"  {self._earlier(int(request_number[1:]))}{line}\n")
            else:
                line = status_line(symbol, text, code, self._color)
                self.output.write(f"  {line}\n")
            self.output.flush()
            self._last_display_was_idle = False
            return
        if event[0] == "grant":
            self.output.write(f"  {self._paint(event[1], _DIM)}\n")
            self.output.flush()
            self._last_display_was_idle = False
            return

        if event[0] == "rejection_summary":
            batch = event[1]
            count = batch["count"]
            detail = f"{count} request{'' if count == 1 else 's'} rejected (see log)"
            line = status_line("!", detail, _DIM, self._color)
            self.output.write(f"  {line}\n")
            self.output.flush()
            self._last_display_was_idle = False
            return

        _, request_number = event
        if self._last_display_was_idle:
            return
        self.output.write(self._paint("\u2500" * self._width(), _DIM) + "\n")
        idle_line = status_line(
            "\u2022", paint_keys(IDLE_TEXT, IDLE_KEYS, self._color), _CYAN, self._color
        )
        self.output.write(idle_line + "\n")
        self.output.flush()
        self._last_display_was_idle = True

    def _earlier(self, number):
        """Name an earlier question by its time, if another came after it."""
        stamp = self._asked.get(number)
        if stamp is None or number == next(reversed(self._asked)):
            return ""
        return self._paint(stamp, _DIM) + " "

    @staticmethod
    def _use_color(output):
        return use_color(output)

    def _paint(self, text, code):
        return paint(text, code, self._color)

    def _field(self, label, value, code=None, labels=_LABEL_WIDTH):
        # Wrap long values under the value column so the table keeps its shape.
        chunks = self._wrap_columns(value, self._value_width(labels))
        return self._format_field(label, chunks, code, labels)

    def _detail(self, label, value):
        return self._field(label, value, _DIM, _DETAILS_LABEL_WIDTH)

    def _context_field(self, label, value):
        """Wrap a detail to two rows, preserving both ends when shortened."""
        room = self._value_width(_DETAILS_LABEL_WIDTH)
        text = self._safe_text(value)
        wrapped = self._wrap_columns(text, room)
        if len(wrapped) > 2:
            chunks = [
                self._take_columns(text, room - 3) + "...",
                self._tail_columns(text, room),
            ]
        else:
            chunks = wrapped
        return self._format_field(label, chunks, _DIM, _DETAILS_LABEL_WIDTH)

    def _command_field(self, command):
        """Show embedded newlines visibly without letting them forge fields."""
        room = self._value_width()
        indent = " " * (2 + _LABEL_WIDTH + 1)
        label = self._paint("Command".ljust(_LABEL_WIDTH), _DIM)
        rendered = []
        for line_number, part in enumerate(command.split("\n")):
            prefix = "| " if line_number else ""
            available = max(room - self._display_width(prefix), 1)
            chunks = self._wrap_columns(part, available)
            for chunk_number, chunk in enumerate(chunks):
                marker = prefix if chunk_number == 0 else ""
                if not rendered:
                    rendered.append(f"  {label} {marker}{chunk}")
                else:
                    rendered.append(f"{indent}{marker}{chunk}")
        return "\n".join(rendered)

    def _format_field(self, label, chunks, code=None, labels=_LABEL_WIDTH):
        label = self._paint(label.ljust(labels), _DIM)
        if code is not None:
            chunks = [self._paint(chunk, code) for chunk in chunks]
        indent = " " * (2 + labels + 1)
        return f"  {label} " + f"\n{indent}".join(chunks)

    def _value_width(self, labels=_LABEL_WIDTH):
        return max(self._width() - 2 - labels - 1, 8)

    @staticmethod
    def _width():
        return max(40, min(shutil.get_terminal_size().columns, _MAX_WIDTH))

    @staticmethod
    def _char_width(char):
        category = unicodedata.category(char)
        if category == "Cf":
            return 0
        if category in {"Mn", "Me"}:
            return 1
        if ord(char) > 0x7f:
            return 2
        return 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1

    @classmethod
    def _display_width(cls, text):
        return sum(cls._char_width(char) for char in text)

    @classmethod
    def _wrap_columns(cls, text, width):
        chunks = []
        current = []
        current_width = 0
        for char in text:
            char_width = cls._char_width(char)
            if char_width and current_width + char_width > width and current:
                chunks.append("".join(current))
                current = []
                current_width = 0
            current.append(char)
            current_width += char_width
        if current or not chunks:
            chunks.append("".join(current))
        return chunks

    @classmethod
    def _take_columns(cls, text, width):
        taken = []
        current_width = 0
        for char in text:
            char_width = cls._char_width(char)
            if char_width and current_width + char_width > width:
                break
            taken.append(char)
            current_width += char_width
        return "".join(taken)

    @classmethod
    def _tail_columns(cls, text, width):
        taken = []
        current_width = 0
        for char in reversed(text):
            char_width = cls._char_width(char)
            if char_width and current_width + char_width > width:
                break
            taken.append(char)
            current_width += char_width
        return "".join(reversed(taken))

    @staticmethod
    def _hour_offered(request):
        return request.get("hour_allowed", True) and not request.get("once_only")

    @staticmethod
    def _script_flags(request):
        """Return what is unusual about the script, or why there is no hour."""
        script = request.get("script")
        # For root there is no hour choice at all, so it is not mentioned.
        no_hour = "" if request.get("root") else " - 1 hour is not offered"
        known = request.get("code_known", request.get("hour_allowed", True))
        flags = []
        if script is not None and request.get("script_changed"):
            flags.append("CHANGED since last allowed")
        if not known:
            what = "not identified or too large" if script is None else "may run other code"
            flags.append(what + no_hour)
        return flags

    def _script_lines(self, request):
        script = request["script"]
        if script.path == request["exe"]:
            path = self._detail("Script", "the executable")
        else:
            path = self._context_field("Script", script.path)
        about = (
            f"{len(script.content)} bytes, sha256 {script.digest[:12]}, "
            f"modified {_age_text(script.age())} ago"
        )
        lines = [path, self._detail("", about)]
        if script.writable:
            lines.append(self._detail("", "writable by agent"))
        return lines

    def _render_script(self, script):
        """Return the script text for the owner, safe to print.

        Every row starts with a bar, so the script cannot imitate a question.
        """
        room = self._width() - 4
        rows = []
        lines = script.content.decode("utf-8", errors="replace").split("\n")
        if lines[-1] == "":
            lines.pop()
        complete = 0
        for line in lines:
            # A line longer than all rows together need not be escaped whole.
            text = self._safe_text(line[: MAX_SCRIPT_ROWS * room + 1].replace("\t", "    "))
            chunks = self._wrap_columns(text, room)
            if len(rows) + len(chunks) > MAX_SCRIPT_ROWS:
                rows += [
                    ("|" if not number else ":", chunk)
                    for number, chunk in enumerate(chunks[: MAX_SCRIPT_ROWS - len(rows)])
                ]
                break
            rows += [("|" if not number else ":", chunk) for number, chunk in enumerate(chunks)]
            complete += 1
        output = [""]
        output.append(self._paint(f"  Script text, {len(lines)} lines:", _BOLD))
        output += [f"  {self._paint(mark, _DIM)} {chunk}" for mark, chunk in rows]
        if complete < len(lines):
            output.append(
                "  "
                + status_line(
                    "!",
                    f"NOT SHOWN IN FULL: only {complete} of {len(lines)} lines fit.",
                    _RED,
                    self._color,
                )
            )
        else:
            output.append(self._paint("  End of script.", _DIM))
        return "\n".join(output) + "\n"

    def _choice_lines(self, choices=_CHOICES):
        available = self._width() - 2
        rows = []
        row = []
        row_width = 0
        for key, text in choices:
            option = f"{key} {text}"
            option_width = self._display_width(option)
            if row and row_width + 4 + option_width > available:
                rows.append(row)
                row = []
                row_width = 0
            if row:
                row_width += 4
            row.append((key, text))
            row_width += option_width
        if row:
            rows.append(row)
        return [
            "  "
            + "    ".join(
                f"{self._paint(key, _CYAN)} {text}" for key, text in options
            )
            for options in rows
        ]

    def _phone_choice_lines(self):
        """The keys left in the terminal when the answer comes from the phone."""
        lines = self._choice_lines((_CHOICES[0], _VIEW_CHOICE))
        text = self.phone.allow_text()
        if len(text) + 26 > self._width():
            return [f"  {text}", *lines]
        return [f"  {text}  {lines[0]}", *lines[1:]]

    def _phone_view(self, request):
        """Return the same question as plain data for the phone page.

        ``main`` and ``details`` are rows of label, text and kind. The page
        shows every row in full, above the buttons.
        """
        safe = self._safe_text
        agent = safe(request.get("agent") or "An agent")
        place = safe(request.get("place") or "")
        action = f"wants to {safe(request['why'])}"
        command = self._safe_command_text(shlex.join(request["argv"]))
        main = [["Command", command, "mono"]]
        flags = self._script_flags(request)
        if flags:
            main.append(["Script", ", ".join(flags), "warn"])
        if request.get("warning"):
            main.append(["Warning", safe(request["warning"]), "warn"])
        for reference in request["env"].values():
            main.append(["Secret", safe(reference), "mono secret"])
        for name, value in self._unusual_env(request).items():
            main.append(["Env", f"{safe(name)}={safe(value)}", "mono warn"])

        parent = request["parent_cmdline"]
        if not isinstance(parent, str):
            parent = shlex.join(parent)
        details = [
            ["Parent", safe(parent)[:_MAX_PHONE_FIELD], "mono"],
            ["Directory", safe(request["cwd"]), "mono"],
            ["Executable", safe(request["exe"]), "mono"],
        ]
        for name, reference in request["env"].items():
            details.append(["Variable", f"{safe(name)} = {safe(reference)}", "mono"])
        for name, value in request.get("pass_env", {}).items():
            details.append(["Env", f"{safe(name)}={safe(value)}", "mono"])
        title = f"{agent} [{place}] {action}" if place else f"{agent} {action}"
        view = {
            "title": title[:_MAX_PHONE_TITLE],
            "agent": agent,
            "place": place,
            "action": action,
            "root": bool(request.get("root")),
            "main": main,
            "details": details,
            "script": "",
        }
        script = request.get("script")
        if script is not None:
            size = f"{len(script.content)} bytes, sha256 {script.digest[:12]}"
            path = "the executable" if script.path == request["exe"] else safe(script.path)
            details.append(["Script", f"{path}\n{size}", "mono"])
            view["script"] = self._phone_script(script)
        return view

    def _phone_script(self, script):
        lines = script.content.decode("utf-8", errors="replace").split("\n")
        if lines[-1] == "":
            lines.pop()
        shown = []
        size = 0
        for line in lines[:MAX_SCRIPT_ROWS]:
            text = self._safe_text(line[:_MAX_PHONE_SCRIPT].replace("\t", "    "))
            size += len(text) + 1
            if size > _MAX_PHONE_SCRIPT:
                break
            shown.append(text)
        if len(shown) < len(lines):
            shown.insert(0, f"NOT SHOWN IN FULL: only {len(shown)} of {len(lines)} lines fit.\n")
        return "\n".join(shown)

    def _flush_pending_input(self):
        fd = self.input.fileno()
        if os.isatty(fd):
            termios.tcflush(fd, termios.TCIFLUSH)
            return

        while True:
            readable, _, _ = select.select([fd], [], [], 0)
            if not readable or not os.read(fd, 4096):
                return

    def _read_byte(self, deadline, blink=None):
        """Return one byte, ``b""`` at the end of input, or ``_TIMEOUT``.

        ``blink`` is a ``[next time, count]`` list kept by the caller while
        the window title should blink.
        """
        fd = self.input.fileno()
        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                return _TIMEOUT
            question = self._question
            if blink is not None:
                if now >= blink[0]:
                    with self._display_lock:
                        set_title(self.output, QUESTION_TITLES[blink[1] % 2])
                    blink[0] = now + _BLINK_SECONDS
                    blink[1] += 1
                remaining = min(remaining, blink[0] - now)
            wake = [] if question is None else [question.wake_fd]
            readable, _, _ = select.select([fd, *wake], [], [], remaining)
            if wake and wake[0] in readable:
                return _TIMEOUT  # The phone has answered: stop waiting here.
            if readable:
                return os.read(fd, 1)

    def _read_choice(self, deadline):
        """Read one key and return its text, or None at the end of input."""
        blink = [time.monotonic(), 0]
        while True:
            byte = self._read_byte(deadline, blink)
            if byte is _TIMEOUT:
                return _TIMEOUT
            if not byte:
                return None
            if byte in b"\r\n":
                continue
            char = byte
            # The other bytes of one UTF-8 character arrive together.
            length = 1 + (byte >= b"\xc0") + (byte >= b"\xe0") + (byte >= b"\xf0")
            while len(char) < length:
                byte = self._read_byte(min(deadline, time.monotonic() + 0.1))
                if byte is _TIMEOUT or not byte:
                    break
                char += byte
            text = char.decode("utf-8", errors="replace")
            if self._choice(text) is not None:
                return text
            while True:
                byte = self._read_byte(
                    min(deadline, time.monotonic() + _WRONG_KEY_SECONDS)
                )
                if byte is _TIMEOUT or not byte or byte in b"\r\n":
                    return text

    def _read_answer(self, deadline, max_bytes=_MAX_ANSWER_BYTES, blink=False):
        """Read one line; Backspace and Ctrl+U work without the terminal."""
        answer = bytearray()
        too_long = False
        blink = [time.monotonic(), 0] if blink else None
        resumed = term.resume_count
        while True:
            byte = self._read_byte(deadline, blink)
            if resumed != term.resume_count:
                # Stopped with Ctrl+Z halfway: the owner starts the line again.
                resumed = term.resume_count
                answer.clear()
                too_long = False
            if byte is _TIMEOUT:
                return _TIMEOUT
            if not byte:
                return None
            if byte in b"\r\n":
                if too_long:
                    return "\0"  # Neither a PIN nor a command.
                return answer.decode("utf-8", errors="replace")
            if byte in b"\x7f\x08":
                while answer and answer[-1] & 0xC0 == 0x80:
                    answer.pop()
                if answer:
                    answer.pop()
            elif byte == b"\x15":
                answer.clear()
                too_long = False
            elif not too_long:
                answer.extend(byte)
                if len(answer) > max_bytes:
                    answer.clear()
                    too_long = True

    def _render(self, request):
        """Return the question: only what the decision needs, most important first.

        The header names the agent, project, branch and reason; the rest of where
        the request comes from is shown by ``v``. Anything unusual or dangerous
        stays here.
        """
        header = ["", *self._header_lines(request)]
        choices = _CHOICES
        if self._hour_offered(request):
            choices += (_HOUR_CHOICE,)
        choices += (_VIEW_CHOICE,)
        if self.phone is None:
            answer = ["", *self._choice_lines(choices), DECISION_TEXT]
        else:
            answer = ["", *self._phone_choice_lines(), DECISION_TEXT]

        blocks = [
            self._command_lines(request),
            self._secret_lines(request),
            self._env_lines(
                self._unusual_env(request),
                lambda label, text: self._field(label, text, _YELLOW),
            ),
        ]
        fields = [line for block in blocks for line in block]
        rows = "\n".join([*header, *fields, *answer]).count("\n") + 3
        if rows > shutil.get_terminal_size().lines:
            # The top scrolls away; an agent must not be able to push the
            # command there with long text elsewhere, so it comes last.
            fields = [line for block in reversed(blocks) for line in block]
        return "\n".join([*header, *fields, *answer])

    def _header_lines(self, request):
        """Say who wants to do what; the time is on the right.

        Later rows are indented more than the labels below: the reason is the
        agent's text and must not look like a field of the question.
        """
        width = self._width()
        agent = self._safe_text(request.get("agent") or "An agent")
        stamp = datetime.now().strftime("%H:%M")
        number = request.get("request_number")
        if number is not None:
            self._asked[number] = stamp
            while len(self._asked) > _MAX_ASKED:
                del self._asked[next(iter(self._asked))]
        first_room = width - 2 - len(stamp) - 2
        place = self._safe_text(request.get("place") or "")
        # The place is chosen by the agent and must not imitate the rest.
        place = place.replace("[", "(").replace("]", ")")
        if place:
            room = first_room - self._display_width(f"{agent} [] wants to")
            if self._display_width(place) > room:
                tail = max((room - 3) // 2, 1)
                head = max(room - 3 - tail, 1)
                place = (
                    self._take_columns(place, head)
                    + "..."
                    + self._tail_columns(place, tail)
                )
            who = f"{agent} [{place}] wants to"
            # The project is what the owner looks for first.
            painted = f"{agent} [{self._paint(place, _BOLD)}] wants to"
        else:
            who = painted = f"{agent} wants to"

        used = self._display_width(who)
        rows = [""]
        room = first_room - used - 1
        for word in self._safe_text(request["why"]).split():
            if rows[-1] and self._display_width(f"{rows[-1]} {word}") <= room:
                rows[-1] += f" {word}"
                continue
            if rows[-1] or self._display_width(word) > room:
                rows.append("")
                room = width - 4
            chunks = self._wrap_columns(word, room)
            rows[-1] = chunks[0]
            rows += chunks[1:]
        if len(rows) > _MAX_REASON_ROWS:
            rows[_MAX_REASON_ROWS - 1 :] = [
                self._take_columns(rows[_MAX_REASON_ROWS - 1], width - 7) + "..."
            ]
        if rows[0]:
            painted += f" {rows[0]}"
            used += 1 + self._display_width(rows[0])
        gap = " " * max(width - 2 - used - len(stamp), 1)
        return [
            f"  {painted}{gap}{self._paint(stamp, _DIM)}",
            *(f"    {row}" for row in rows[1:]),
            "",
        ]

    def _command_lines(self, request):
        """The command and what is unusual about it."""
        lines = []
        if request.get("root"):
            lines.append(self._field("User", "RUNS AS ROOT", _RED))
        command = self._safe_command_text(shlex.join(request["argv"]))
        field = self._command_field(command)
        lines.append(field)
        if "\n" in command or field.count("\n") > 2:
            size = f"{len(command)} chars"
            if "\n" in command:
                size += f", {command.count(chr(10)) + 1} lines"
            lines.append(self._field("", size, _DIM))
        flags = self._script_flags(request)
        if flags:
            lines.append(self._field("Script", ", ".join(flags), _YELLOW))
        if request.get("warning"):
            lines.append(
                self._field("Warning", self._safe_text(request["warning"]), _YELLOW)
            )
        return lines

    def _secret_lines(self, request):
        lines = []
        label = "Secrets" if len(request["env"]) > 1 else "Secret"
        for reference in request["env"].values():
            lines.append(self._field(label, self._safe_text(reference), _SOFT_YELLOW))
            label = ""
        return lines

    @staticmethod
    def _unusual_env(request):
        """Return the variables the owner must see without asking.

        Programs read settings from HOME, so only the owner's own HOME, and
        not for root, is left to the details.
        """
        env = dict(request.get("pass_env", {}))
        if not request.get("root") and env.get("HOME") == _OWNER_HOME:
            del env["HOME"]
        return env

    def _env_lines(self, env, field):
        lines = []
        label = "Env"
        for name, value in env.items():
            text = f"{self._safe_text(name)}={self._safe_text(value)}"
            lines.append(field(label, text))
            label = ""
        return lines

    def _render_details(self, request):
        """Return everything the question leaves out, for ``v``."""
        parent_cmdline = request["parent_cmdline"]
        if not isinstance(parent_cmdline, str):
            parent_cmdline = shlex.join(parent_cmdline)
        lines = [
            "",
            self._context_field("Parent", parent_cmdline),
            self._context_field("Directory", request["cwd"]),
            self._context_field("Executable", request["exe"]),
            self._detail("Client PID", self._safe_text(request["pid"])),
        ]
        label = "Secrets"
        for name, reference in request["env"].items():
            text = f"{self._safe_text(name)} = {self._safe_text(reference)}"
            lines.append(self._detail(label, text))
            label = ""
        if request.get("once_only"):
            names = self._safe_text(", ".join(request["once_only"]))
            lines.append(
                self._detail(
                    "", f"tagged keepassbro-once, 1 hour is not offered: {names}"
                )
            )
        lines += self._env_lines(request.get("pass_env", {}), self._detail)
        script = request.get("script")
        if script is None:
            return "\n".join(lines) + "\n"
        lines += self._script_lines(request)
        return "\n".join(lines) + "\n" + self._render_script(script)

    @staticmethod
    def _safe_text(value):
        """Keep untrusted request text from changing terminal control state."""
        text = str(value)
        escaped = []
        for char in text:
            category = unicodedata.category(char)
            if category in {"Cc", "Cf", "Cs", "Mn", "Me", "Zl", "Zp", "Co", "Cn"}:
                codepoint = ord(char)
                if codepoint <= 0xff:
                    escaped.append(f"\\x{codepoint:02x}")
                elif codepoint <= 0xffff:
                    escaped.append(f"\\u{codepoint:04x}")
                else:
                    escaped.append(f"\\U{codepoint:08x}")
            else:
                escaped.append(char)
        return "".join(escaped)

    @staticmethod
    def _safe_command_text(value):
        """Escape command controls while preserving line breaks for display."""
        return "\n".join(Prompter._safe_text(line) for line in str(value).split("\n"))
