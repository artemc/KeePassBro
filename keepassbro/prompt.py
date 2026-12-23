"""Interactive approval prompts for secret requests."""

from datetime import datetime
import hashlib
import hmac
import os
import select
import shlex
import shutil
import threading
import termios
import time
import unicodedata

from keepassbro.term import CYAN as _CYAN, DIM as _DIM
from keepassbro.term import GREEN as _GREEN, HEADER as _HEADER, RED as _RED
from keepassbro.term import SOFT_YELLOW as _SOFT_YELLOW
from keepassbro.term import YELLOW as _YELLOW, hidden_input, paint, status_line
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
_LABEL_WIDTH = 11

IDLE_TITLE = "keepassbro"
# Plain ASCII, so that every font can show it.
QUESTION_TITLES = ("[?] keepassbro: approve?", "[ ] keepassbro: approve?")
_BLINK_SECONDS = 1
IDLE_TEXT = "Waiting for requests. Type ? for commands, Ctrl+C to stop."
_ANSWERS = "[n / y<PIN> / h<PIN>]: "
_ANSWERS_WITHOUT_HOUR = "[n / y<PIN>]: "
MAX_SCRIPT_ROWS = 400
MAX_VIEW_EXTENSIONS = 3
DECISION_TEXT = f"Decision {_ANSWERS}"

_CHOICES = (("n", "deny"), ("y", "allow once"))
_HOUR_CHOICE = ("h", "allow for 1 hour")
_VIEW_CHOICE = ("v", "view script")

_OUTCOMES = {
    "deny": ("\u2717 denied", _RED),
    "once": ("\u2713 allowed once", _GREEN),
    "hour": ("\u2713 allowed for 1 hour", _GREEN),
    "timeout": ("\u2717 timed out - denied", _RED),
    "bad_pin": ("\u2717 wrong PIN - denied", _RED),
}

_DECISIONS = {"y": "once", "h": "hour"}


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
    ``request_number`` used to label the prompt and its status lines. An
    optional ``script`` (a ``keepassbro.script.Script``) is described in the
    question and shown in full by the answer ``v``. Content other than that
    approved last time for the same path is marked. ``hour_allowed=False``
    takes the hour choice away because of the command, ``once_only``
    (names of secrets) because the owner tagged their entries in KeePass.

    An approval is one hidden line: ``n`` denies, ``y<PIN>`` allows once and
    ``h<PIN>`` allows for an hour. Without ``pin`` nothing can be approved.
    Any other line is a wrong attempt; after ``MAX_PIN_ATTEMPTS`` in one
    request it is denied as ``bad_pin``. ``LOCK_AFTER_BAD_PIN_REQUESTS`` such
    requests in a row lock approvals until ``unlock``. Wrong attempts are
    summed across requests and only a correct PIN resets the sum, so stopping
    short of the limit with ``n`` or a timeout does not give free guesses.
    The typed line is never written to the output, a log or an exception.
    """

    def __init__(self, input, output, timeout=120, pin=None):
        if timeout < 0:
            raise ValueError("timeout must be non-negative")
        self.input = input
        self.output = output
        self.timeout = timeout
        self.pin = pin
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

    def _decision(self, answer, hour_allowed=True):
        """Map one answer line to a decision, or None for a wrong attempt."""
        answer = answer.strip()
        if answer == "n":
            return "deny"
        decision = _DECISIONS.get(answer[:1])
        if decision is None or self.pin is None:
            return None
        if decision == "hour" and not hour_allowed:
            # The PIN is not checked, so the reply says nothing about it.
            return None
        return decision if self.pin.matches(answer[1:]) else None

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
            with hidden_input(self.input):
                try:
                    rendered = self._render(prompt_request)
                    question, decision_line = rendered.rsplit("\n", 1)
                    hour_allowed = self._hour_offered(prompt_request)
                    with self._display_lock:
                        self._interaction_active = True
                        self.output.write(question + "\n")
                        self.output.flush()
                    self._pause_after_previous_question(request_number)
                    with self._display_lock:
                        self.output.write(decision_line)
                        if self.output.isatty():
                            # The terminal decides whether this is a sound, a
                            # notification or nothing.
                            self.output.write("\a")
                        self.output.flush()

                    self._flush_pending_input()
                    deadline = time.monotonic() + self.timeout
                    attempts = 0
                    extensions = 0

                    while True:
                        answer = self._read_answer(deadline, blink=True)
                        if answer is _TIMEOUT:
                            outcome = "timeout"
                            return "timeout"
                        if answer is None:
                            return "deny"
                        if script is not None and answer.strip() == "v":
                            # Anyone who can type here can ask for this, so
                            # it needs no PIN and extends the time only a few
                            # times.
                            with self._display_lock:
                                self.output.write(self._render_script(script))
                                self.output.write(rendered)
                                self.output.flush()
                            self._flush_pending_input()
                            if extensions < MAX_VIEW_EXTENSIONS:
                                extensions += 1
                                deadline = time.monotonic() + self.timeout
                            continue
                        decision = self._decision(answer, hour_allowed)
                        if decision is not None:
                            if decision != "deny":
                                self.unlock()
                                if script is not None:
                                    self._approved_scripts[script.path] = script.digest
                            outcome = decision
                            return decision
                        attempts += 1
                        if self._wrong_attempt(attempts):
                            outcome = "bad_pin"
                            return "bad_pin"
                        left = MAX_PIN_ATTEMPTS - attempts
                        answers = _ANSWERS if hour_allowed else _ANSWERS_WITHOUT_HOUR
                        problem = "Wrong answer"
                        if not hour_allowed and answer.strip()[:1] == "h":
                            problem = "h is not available here"
                        with self._display_lock:
                            line = status_line(
                                "?",
                                f"{problem} ({left} attempts left) {answers}",
                                _YELLOW,
                                self._color,
                            )
                            self.output.write(f"\n  #{request_number} {line}")
                            self.output.flush()
                finally:
                    with self._display_lock:
                        if outcome is not None:
                            self._write_outcome(outcome, request_number)
                            if outcome == "bad_pin" and self.locked:
                                self._write_locked_notice()
                        set_title(self.output, IDLE_TITLE)
                        self._last_question_ended_at = time.monotonic()
                        self._interaction_active = False
                        self._flush_pending_display()

    def _pause_after_previous_question(self, request_number):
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
            self.output.write(f"  #{request_number} {line}\n")
            self.output.flush()
        time.sleep(_FOLLOW_UP_PAUSE_SECONDS)

    def _write_locked_notice(self):
        line = status_line(
            "!",
            "Approvals locked after wrong PINs. Type u to unlock.",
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

    def notify_granted(self, request):
        """Show one dim line for a run approved by an existing hour grant."""
        request_number = request.get("request_number", "?")
        stamp = datetime.now().strftime("%H:%M:%S")
        names = ", ".join(
            self._safe_text(name)
            for name in (*request["env"], *request.get("pass_env", {}))
        )
        argv = self._safe_text(shlex.join(request["argv"]))
        line = f"#{request_number} {stamp} auto-approved (1h grant) [{names}]: {argv}"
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
                    self._start_rejection_batch_locked(request_number, now)
            else:
                if self._rejection_batch is None:
                    self._start_rejection_batch_locked(request_number, now)
                else:
                    self._rejection_batch["last"] = request_number
                    self._rejection_batch["count"] += 1
            self._submit_display_locked(("idle", None))

    def _start_rejection_batch_locked(self, request_number, now):
        batch = {"first": request_number, "last": request_number, "count": 1}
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

    def _write_outcome(self, outcome, request_number):
        # Echo is off, so the owner's Enter did not move to a new line.
        text, code = _OUTCOMES[outcome]
        mark, text = text.split(" ", 1)
        line = status_line(mark, text, code, self._color)
        self.output.write(f"\n  #{request_number} {line}\n")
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
            if text.startswith("#") and " " in text:
                request_number, detail = text.split(" ", 1)
                line = status_line(symbol, detail, code, self._color)
                self.output.write(f"  {request_number} {line}\n")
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
            request_range = f"#{batch['first']}-#{batch['last']}:"
            detail = (
                f"{batch['count']} requests rejected (see log)"
            )
            line = status_line(request_range, detail, _DIM, self._color)
            self.output.write(f"  {line}\n")
            self.output.flush()
            self._last_display_was_idle = False
            return

        _, request_number = event
        if self._last_display_was_idle:
            return
        self.output.write(self._paint("\u2500" * self._width(), _DIM) + "\n")
        idle_line = status_line("\u2022", IDLE_TEXT, _CYAN, self._color)
        self.output.write(idle_line + "\n")
        self.output.flush()
        self._last_display_was_idle = True

    @staticmethod
    def _use_color(output):
        return use_color(output)

    def _paint(self, text, code):
        return paint(text, code, self._color)

    def _field(self, label, value, code=None):
        # Wrap long values under the value column so the table keeps its shape.
        room = self._value_width()
        chunks = self._wrap_columns(value, room)
        return self._format_field(label, chunks, code)

    def _context_field(self, label, value, code=None, rows=2):
        """Wrap a value to ``rows`` rows, preserving both ends when shortened."""
        room = self._value_width()
        text = self._safe_text(value)
        wrapped = self._wrap_columns(text, room)
        if len(wrapped) > rows:
            head = wrapped[: rows - 2]
            rest = text[sum(len(chunk) for chunk in head) :]
            chunks = [
                *head,
                self._take_columns(rest, room - 3) + "...",
                self._tail_columns(text, room),
            ]
        else:
            chunks = wrapped
        return self._format_field(label, chunks, code)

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

    def _format_field(self, label, chunks, code=None):
        label = self._paint(label.ljust(_LABEL_WIDTH), _DIM)
        if code is not None:
            chunks = [self._paint(chunk, code) for chunk in chunks]
        indent = " " * (2 + _LABEL_WIDTH + 1)
        return f"  {label} " + f"\n{indent}".join(chunks)

    def _value_width(self):
        return max(self._width() - 2 - _LABEL_WIDTH - 1, 8)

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

    def _script_lines(self, request):
        """Describe the script file, or say why there is no hour choice."""
        script = request.get("script")
        # For root there is no hour choice at all, so it is not mentioned.
        root = request.get("root", False)
        known = request.get("code_known", request.get("hour_allowed", True))
        no_hour = "" if root else " - 1 hour is not offered"
        if script is None:
            if known:
                return []
            return [
                self._field(
                    "Script",
                    f"not identified or too large{no_hour}",
                    _YELLOW,
                )
            ]
        if script.path == request["exe"]:
            lines = [self._field("Script", "the executable")]
        else:
            lines = [self._context_field("Script", script.path)]
        lines.append(
            self._field(
                "",
                f"{len(script.content)} bytes, sha256 {script.digest[:12]}, "
                f"modified {_age_text(script.age())} ago",
                _DIM,
            )
        )
        flags = []
        if request.get("script_changed"):
            flags.append("CHANGED since last approval")
        if script.writable:
            flags.append("writable by agent")
        if not known:
            flags.append(f"may run other code{no_hour}")
        if flags:
            lines.append(self._field("", ", ".join(flags), _YELLOW))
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
        output.append(self._paint(f"  Script text, {len(lines)} lines:", _HEADER))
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
            option = f"{key}: {text}"
            option_width = self._display_width(option)
            if row and row_width + 3 + option_width > available:
                rows.append(row)
                row = []
                row_width = 0
            if row:
                row_width += 3
            row.append((key, text))
            row_width += option_width
        if row:
            rows.append(row)
        return [
            "  "
            + "   ".join(
                f"{self._paint(key, _CYAN)}: {text}" for key, text in options
            )
            for options in rows
        ]

    def _flush_pending_input(self):
        fd = self.input.fileno()
        if os.isatty(fd):
            termios.tcflush(fd, termios.TCIFLUSH)
            return

        while True:
            readable, _, _ = select.select([fd], [], [], 0)
            if not readable or not os.read(fd, 4096):
                return

    def _read_answer(self, deadline, max_bytes=_MAX_ANSWER_BYTES, blink=False):
        fd = self.input.fileno()
        answer = bytearray()
        too_long = False
        next_blink = time.monotonic()
        blinks = 0
        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                return _TIMEOUT
            if blink:
                if now >= next_blink:
                    with self._display_lock:
                        set_title(self.output, QUESTION_TITLES[blinks % 2])
                    blinks += 1
                    next_blink = now + _BLINK_SECONDS
                remaining = min(remaining, next_blink - now)
            readable, _, _ = select.select([fd], [], [], remaining)
            if not readable:
                continue

            byte = os.read(fd, 1)
            if not byte:
                return None
            if byte == b"\n":
                if too_long:
                    return ""
                return answer.decode("utf-8", errors="replace")
            if not too_long:
                answer.extend(byte)
                if len(answer) > max_bytes:
                    answer.clear()
                    too_long = True

    def _render(self, request):
        parent_cmdline = request["parent_cmdline"]
        if not isinstance(parent_cmdline, str):
            parent_cmdline = shlex.join(parent_cmdline)

        width = self._width()
        title = f" Secret request #{request.get('request_number', self._count)}"
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S") + " "
        gap = max(width - len(title) - len(stamp), 1)
        rule = self._paint("\u2501" * width, _HEADER)
        thin_rule = self._paint("\u2500" * width, _DIM)
        header = [
            "",
            rule,
            self._paint(title, _HEADER) + " " * gap + self._paint(stamp, _DIM),
            rule,
        ]
        main = self._main_lines(request)
        details = self._detail_lines(request, parent_cmdline)

        hour_allowed = self._hour_offered(request)
        decision_text = DECISION_TEXT
        choices = _CHOICES
        if hour_allowed:
            choices += (_HOUR_CHOICE,)
        else:
            decision_text = f"Decision {_ANSWERS_WITHOUT_HOUR}"
        if request.get("script") is not None:
            choices += (_VIEW_CHOICE,)
        answer = [
            *self._choice_lines(choices),
            "  " + status_line("?", decision_text, _YELLOW, self._color),
        ]

        blocks = [main, details]
        rows = "\n".join(header + main + details + answer).count("\n") + 3
        if rows > shutil.get_terminal_size().lines:
            # The top scrolls away; an agent must not be able to push the
            # secrets and the command there with long text elsewhere.
            blocks.reverse()
        lines = header
        for block in blocks:
            lines += [*block, thin_rule]
        return "\n".join(lines + answer)

    def _main_lines(self, request):
        """What the owner decides on: secrets, command, its script, reason."""
        lines = []
        if request.get("root"):
            lines.append(self._field("User", "RUNS AS ROOT", _RED))
        label = "Secrets"
        for name, reference in request["env"].items():
            lines.append(
                self._field(
                    label,
                    f"{self._safe_text(name)} = {self._safe_text(reference)}",
                    _SOFT_YELLOW,
                )
            )
            label = ""
        if request.get("once_only") and not request.get("root"):
            lines.append(
                self._field(
                    "",
                    "tagged keepassbro-once, 1 hour is not offered: "
                    + self._safe_text(", ".join(request["once_only"])),
                    _YELLOW,
                )
            )
        command = self._safe_command_text(shlex.join(request["argv"]))
        field = self._command_field(command)
        lines.append(field)
        if "\n" in field:
            size = f"{len(command)} chars"
            if "\n" in command:
                size += f", {command.count(chr(10)) + 1} lines"
            lines.append(self._field("", size, _DIM))
        lines.extend(self._script_lines(request))
        lines.append(self._context_field("Reason", request["why"], _CYAN, rows=4))
        return lines

    def _detail_lines(self, request, parent_cmdline):
        """Where the request comes from, dimmed; only warnings stand out."""
        lines = [
            self._context_field("Parent", parent_cmdline, _DIM),
            self._context_field("Directory", request["cwd"], _DIM),
            self._context_field("Executable", request["exe"], _DIM),
            self._field("Client PID", self._safe_text(request["pid"]), _DIM),
        ]
        label = "Env"
        for name, value in request.get("pass_env", {}).items():
            lines.append(
                self._field(
                    label,
                    f"{self._safe_text(name)}={self._safe_text(value)}",
                    _DIM,
                )
            )
            label = ""
        if request.get("warning"):
            warning = f"\u26a0 Warning: {self._safe_text(request['warning'])}"
            first = self._take_columns(warning, self._width() - 2)
            remaining = warning[len(first) :]
            lines.append("  " + self._paint(first, _YELLOW))
            if remaining:
                for chunk in self._wrap_columns(remaining, self._value_width()):
                    lines.append(" " * (2 + _LABEL_WIDTH + 1) + self._paint(chunk, _YELLOW))
        return lines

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
