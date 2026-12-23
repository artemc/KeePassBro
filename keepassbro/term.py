"""Terminal styling and input mode shared by the owner-facing terminal."""

from contextlib import contextmanager
import errno
import os
import re
import select
import termios
import threading

DIM = "2"
RED = "31"
GREEN = "32"
YELLOW = "33"
CYAN = "36"
SOFT_YELLOW = "38;5;179"
BOLD = "1"


def use_color(stream):
    """Follow the NO_COLOR convention and colour only real terminals."""
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    try:
        return os.isatty(stream.fileno())
    except (AttributeError, OSError, ValueError):
        return False


def paint(text, code, enabled):
    if not enabled:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def paint_keys(text, keys, enabled, base=None):
    """Show the keys to press inside a fixed phrase in the color of a choice.

    ``keys`` are matched as whole words. ``base`` is the color of the rest.
    Not for text from a request: its words must not look like keys.
    """
    if not enabled:
        return text
    names = "|".join(re.escape(key) for key in keys)
    parts = re.split(rf"(?<![^\s(])({names})(?=[\s.,:]|$)", text)
    return "".join(
        paint(part, CYAN, True) if index % 2 else paint(part, base, True) if base and part else part
        for index, part in enumerate(parts)
    )


def status_line(mark, text, code, enabled):
    """One owner-facing status line: coloured mark, plain text."""
    return f"{paint(mark, code, enabled)} {text}"


def terminal_mode(stream):
    """Return the terminal mode of ``stream``, or None if it is no terminal."""
    try:
        return termios.tcgetattr(stream.fileno())
    except (AttributeError, OSError, ValueError, termios.error):
        return None


def _set_mode(fd, when, mode):
    """tcsetattr that survives a signal, for example a stop and continue."""
    while True:
        try:
            termios.tcsetattr(fd, when, mode)
            return
        except termios.error as error:
            if error.args[0] != errno.EINTR:
                raise


def _in_background(fd):
    """True if another process group, such as the shell, owns the terminal."""
    try:
        return os.tcgetpgrp(fd) != os.getpgrp()
    except OSError:
        return False


def restore_terminal_mode(stream, mode):
    """Discard unread input and set a mode returned by ``terminal_mode``.

    Unread input may be the start of a PIN, which must not reach the shell.
    Nothing is done for None, or in the background: there the shell has
    already set its own mode, and changing it would stop this process.
    """
    if mode is None:
        return
    try:
        fd = stream.fileno()
        if _in_background(fd):
            return
        termios.tcflush(fd, termios.TCIFLUSH)
        _set_mode(fd, termios.TCSANOW, mode)
    except (AttributeError, OSError, ValueError, termios.error):
        pass


class _HiddenTerminal:
    """One terminal in hidden mode, shared by nested ``hidden_input`` blocks."""

    def __init__(self, stream, original):
        self.stream = stream
        self.original = original
        self.hidden = list(original)
        self.hidden[3] &= ~termios.ECHO
        # Ctrl+D would read as end of input and stop the owner's commands.
        self.hidden[6] = list(original[6])
        self.hidden[6][termios.VEOF] = _DISABLED_CHAR
        self.depth = 0

    def set_keys(self, keys):
        """Deliver every key at once (True) or whole lines (False)."""
        if keys:
            self.hidden[3] &= ~termios.ICANON
            self.hidden[6][termios.VMIN] = b"\x01"
            self.hidden[6][termios.VTIME] = b"\x00"
        else:
            self.hidden[3] |= self.original[3] & termios.ICANON
            for index in (termios.VMIN, termios.VTIME):
                self.hidden[6][index] = self.original[6][index]

    def hide(self):
        """Switch to the hidden mode and discard input typed before it."""
        _set_mode(self.stream.fileno(), termios.TCSAFLUSH, self.hidden)


_DISABLED_CHAR = b"\0"
# Terminal device number -> _HiddenTerminal. The lock is reentrant because
# ``hide_input_again`` runs in a signal handler that may interrupt its holder.
_hidden_terminals = {}
_hidden_lock = threading.RLock()
# Grows on each SIGCONT: a line typed halfway before the stop is lost.
resume_count = 0


@contextmanager
def hidden_input(stream, keys=False):
    """Turn terminal echo and Ctrl+D off for ``stream`` until the block ends.

    Entering discards input typed before it. Blocks for one terminal may be
    nested, also across threads: only the outermost one saves the original
    mode and restores it, on a normal exit, an exception, or a signal that is
    turned into an exception. A stream that is not a terminal has no echo and
    is left alone. With ``keys`` each key can be read without waiting for
    Enter; the reader then handles Backspace itself.
    """
    original = terminal_mode(stream)
    if original is None:
        yield
        return
    device = os.fstat(stream.fileno()).st_rdev
    with _hidden_lock:
        terminal = _hidden_terminals.get(device)
        if terminal is None:
            terminal = _HiddenTerminal(stream, original)
            _hidden_terminals[device] = terminal
        terminal.depth += 1
    try:
        with _hidden_lock:
            if keys:
                terminal.set_keys(True)
            terminal.hide()
        yield
    finally:
        with _hidden_lock:
            terminal.depth -= 1
            if keys and terminal.depth:
                terminal.set_keys(False)
                if not _in_background(stream.fileno()):
                    terminal.hide()
            if terminal.depth == 0:
                # Forget it first: a late SIGCONT must not hide input again.
                del _hidden_terminals[device]
                restore_terminal_mode(terminal.stream, terminal.original)


def hide_input_again():
    """Reapply the hidden mode to terminals inside a ``hidden_input`` block.

    For SIGCONT: a shell sets its own mode, with echo, while the job is
    stopped. Called in the background it stops the process again, until the
    owner brings it to the foreground. Does nothing outside the blocks.
    """
    global resume_count
    resume_count += 1
    with _hidden_lock:
        for terminal in list(_hidden_terminals.values()):
            try:
                terminal.hide()
            except (OSError, ValueError, termios.error):
                pass


def _has_title(stream):
    return stream.isatty() and os.environ.get("TERM", "") not in ("", "dumb", "linux")


def _write_control(stream, sequence):
    """Write a control sequence, or skip it when the terminal cannot take it.

    A lost terminal must not change a decision, and one stopped with Ctrl+S
    must not block the answer timeout or the exit.
    """
    try:
        if not select.select([], [stream], [], 0)[1]:
            return
        stream.flush()
        os.write(stream.fileno(), sequence.encode("utf-8"))
    except OSError:
        pass


def set_title(stream, title):
    """Set the window or tab title. ``title`` must be a constant of keepassbro."""
    if _has_title(stream):
        _write_control(stream, f"\x1b]0;{title}\x1b\\")


def save_title(stream):
    if _has_title(stream):
        _write_control(stream, "\x1b[22;0t")


def restore_title(stream):
    """Bring back the saved title, or none where titles cannot be saved."""
    if _has_title(stream):
        _write_control(stream, "\x1b]0;\x1b\\\x1b[23;0t")
