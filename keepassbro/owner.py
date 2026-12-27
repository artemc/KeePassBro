"""Commands that the owner types to control the service: unlock and the rest."""

from getpass import getpass
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import textwrap
import time

from keepassbro import client, term
from keepassbro.prompt import attempts_left, count_entries
from keepassbro.protocol import GRANT_MINUTES

_ATTEMPTS = 3
_DEFAULT_PORT = 8377
_READY_SECONDS = 15
_UNIT = "keepassbro.service"
_NOT_RUNNING = "KeePassBro is not running. Start it: keepassbro daemon --install"


class _Problem(Exception):
    """A text for the owner; the command ends."""

    def __init__(self, text, exit_code=1):
        super().__init__(text)
        self.exit_code = exit_code


def _say(mark, text, code):
    color = term.use_color(sys.stderr)
    if sys.stderr.isatty():
        width = max(shutil.get_terminal_size().columns - 2, 20)
        text = "\n  ".join(
            textwrap.wrap(text, width, break_long_words=False, break_on_hyphens=False)
        )
    print(term.status_line(mark, text, code, color), file=sys.stderr, flush=True)


def _sentence(text):
    return f"{text[:1].upper()}{text[1:]}."


def _good(text):
    _say("\u2713", text, term.GREEN)


def _warn(text):
    _say("!", text, term.YELLOW)


def _safe(value):
    from keepassbro.prompt import Prompter

    return Prompter._safe_text(value)


def _short(path):
    home = os.path.expanduser("~")
    return _safe("~" + path[len(home) :] if path.startswith(home + "/") else path)


def _call(operation, **fields):
    """Return the reply of the service; ``error`` in it is left to the caller."""
    try:
        return client.request({"op": operation, **fields})
    except client.AgentUnavailable:
        raise _Problem(_NOT_RUNNING, 69) from None
    except client.ClientError:
        raise _Problem("KeePassBro did not answer.", 70) from None


def _checked(reply):
    if not reply["ok"]:
        raise _Problem(_sentence(str(reply.get("message", "unknown error"))))
    return reply


def _status():
    reply = _call("status")
    if reply.get("daemon") is not True:
        raise _Problem(
            "KeePassBro runs in a terminal. Type ? there for its commands."
        )
    return reply


def _password(prompt="Master password: "):
    try:
        password = getpass(prompt)
    except UnicodeError:
        return "\ufffd"  # Not text, so a wrong password.
    except EOFError:
        password = ""
    if not password:
        raise _Problem("Nothing was typed.")
    return password


def _with_password(operation, password=None, **fields):
    """Send a command that needs the master password; ask for it as needed."""
    for attempt in range(1, _ATTEMPTS + 1):
        if password is None:
            password = _password()
        reply = _call(operation, password=password, **fields)
        if reply["ok"] or reply.get("error") != "wrong_password":
            return _checked(reply), password
        password = None
        left = _ATTEMPTS - attempt
        _say("\u2717", f"Wrong master password ({attempts_left(left)})", term.RED)
    raise _Problem("Too many wrong passwords.")


def unlock(path, own_start=False):
    """Open the database; with no device yet, go on to connect one."""
    status = _status()
    if path is not None:
        path = _database_file(path)
    if not status["locked"]:
        _good(f"Already unlocked: {_short(status['database'])}")
        if path not in (None, status["database"]):
            _warn("To open another database: keepassbro lock, then unlock again")
        return 0
    status, password = _open(status, path, own_start)
    if not status["devices"]:
        if not sys.stdin.isatty():
            _warn("No phone or Mac is connected. Run: keepassbro devices")
            return 0
        print("\nNow connect a phone or a Mac, it answers the requests.", file=sys.stderr)
        return _connect(None, password)
    return 0


def _open(status, path=None, own_start=False):
    """Ask for the password, and for the file if needed; return the new status."""
    database = path or status["database"]
    # The owner has just started it: a warning would teach to ignore it.
    if status["suspicious"] and not own_start:
        _warn(status["reason"])
    if database is None:
        if not sys.stdin.isatty():
            raise _Problem("Which database? keepassbro unlock PATH", 2)
        database = _ask_database()
    else:
        print(f"Database: {_short(os.path.abspath(database))}", file=sys.stderr)
    status, password = _with_password("unlock", path=database)
    # Without a device there is one more step in this terminal.
    done = " You can close this terminal." if status["devices"] else ""
    _good(f"Unlocked until the computer restarts.{done}")
    if status["problem"]:
        _warn(_sentence(status["problem"]))
    return status, password


def _database_file(text):
    """Return the full path; a mistake in it is told before the password."""
    path = os.path.abspath(os.path.expanduser(text))
    if not os.path.isfile(path):
        raise _Problem(f"No such file: {_short(path)}")
    return path


def _ask_database():
    for _ in range(_ATTEMPTS):
        text = _ask_path("Database file (.kdbx): ")
        if not text:
            break
        try:
            return _database_file(text)
        except _Problem as problem:
            _say("\u2717", str(problem), term.RED)
    raise _Problem("No database yet. Next: keepassbro unlock PATH")


def _path_matches(text):
    """Return the folders and databases that ``text`` can be completed to."""
    folder, name = os.path.split(text)
    matches = []
    try:
        with os.scandir(os.path.expanduser(folder) or ".") as entries:
            for entry in entries:
                hidden = entry.name.startswith(".") and not name.startswith(".")
                if hidden or not entry.name.startswith(name) or not entry.name.isprintable():
                    continue
                if entry.is_dir():
                    matches.append(os.path.join(folder, entry.name) + "/")
                elif entry.name.lower().endswith(".kdbx"):
                    matches.append(os.path.join(folder, entry.name))
    except OSError:
        pass
    return sorted(matches)


def _ask_path(prompt):
    """Ask for a file; Tab completes it as in a shell."""
    try:
        import readline
    except ImportError:
        return _ask(prompt)
    if not sys.stdout.isatty():  # input() would not use readline.
        return _ask(prompt)

    def complete(text, number):
        if text == "~":
            return "~/" if number == 0 else None
        matches = _path_matches(text)
        return matches[number] if number < len(matches) else None

    readline.set_completer(complete)
    readline.set_completer_delims("\n")  # A path may have spaces.
    readline.parse_and_bind("tab: complete")
    readline.set_auto_history(False)
    try:
        return input(prompt).strip()
    except EOFError:
        return ""
    finally:
        readline.set_completer(None)


def lock():
    if _status()["locked"]:
        _good("Already locked")
        return 0
    _checked(_call("lock"))
    # Done only when a new process without the database answers.
    deadline = time.monotonic() + _READY_SECONDS
    while not (_running() or {}).get("locked"):
        if time.monotonic() >= deadline:
            raise _Problem("It did not lock in time. See: keepassbro status")
        time.sleep(0.1)
    _good("Locked. Running commands are stopped, 15-minute permissions are gone.")
    return 0


def show_status():
    status = _status()
    if status["locked"]:
        _say("\u2022", f"Locked. {status['reason']}", term.YELLOW)
    else:
        _good(f"Unlocked: {count_entries(status['entries'])}")
    rows = [("Database", _short(status["database"]) if status["database"] else "none yet")]
    names = ", ".join(_safe(device["name"]) for device in status["devices"])
    rows.append(("Devices", names or "none"))
    if status["grants"]:
        rows.append(("Allowed", f"for {GRANT_MINUTES} minutes: {status['grants']}"))
    for label, value in rows:
        print(f"  {label.ljust(9)} {value}")
    if status["problem"]:
        _warn(_sentence(status["problem"]))
    return 0


def _ask(prompt):
    print(prompt, end="", file=sys.stderr, flush=True)
    line = sys.stdin.readline()
    return line.strip()


def devices(port=None):
    status, password = _status(), None
    if status["locked"]:
        status, password = _open(status)
    elif status["problem"]:
        _warn(_sentence(status["problem"]))
    known = status["devices"]
    if not known:
        print("No phone or Mac is connected.", file=sys.stderr)
        return _connect(None, password, port)
    color = term.use_color(sys.stderr)
    width = max(len(device["name"]) for device in known)
    for number, device in enumerate(known, 1):
        since = f"connected {device['since']}" if device["since"] else ""
        print(
            f"  {number}. {_safe(device['name']).ljust(width)}   "
            f"{term.paint(since, term.DIM, color)}".rstrip(),
            file=sys.stderr,
        )
    choices = "  c connect one more    Enter leave"
    if len(known) > 1:
        choices = "  c connect one more    number disconnect    Enter leave"
    print(f"\n{choices}", file=sys.stderr)
    answer = _ask("  > ")
    if not answer:
        return 0
    if answer.lower() == "c":
        return _connect(status["url"], password)
    if len(known) < 2 or not answer.isdecimal() or not 1 <= int(answer) <= len(known):
        raise _Problem("No such choice.")
    device = known[int(answer) - 1]
    _with_password("device_disconnect", password, id=device["id"])
    _good(f"{_safe(device['name'])} disconnected")
    return 0


def _connect(url, password=None, port=None):
    fields = {}
    if url is None:
        url = _ask("Address of its page (https://...), Enter: later: ")
        if not url:
            print("Later: keepassbro devices", file=sys.stderr)
            return 0
        fields = {"url": url, "port": port or _DEFAULT_PORT}
    begun, password = _with_password("device_begin", password, **fields)
    try:
        print(
            f"Open {_safe(begun['url'])} on the new device. Ctrl+C: cancel",
            file=sys.stderr,
        )
        deadline = time.monotonic() + begun["seconds"]
        while True:
            found = _checked(_call("device_candidate"))
            if found["code"]:
                break
            if time.monotonic() >= deadline:
                raise _Problem("No device connected.")
        bold = term.paint(found["code"], term.BOLD, term.use_color(sys.stderr))
        print(f"\n  {found['article']} asks to connect. Code: {bold}", file=sys.stderr)
        if _ask(f"  Same code on your {found['noun']}? y/n: ").lower() != "y":
            raise _Problem("Refused.")
        reply, _ = _with_password("device_accept", password, code=found["code"])
    except BaseException:
        try:
            _call("device_cancel")
        except _Problem:
            pass
        raise
    _good(f"{_safe(reply['name'])} connected")
    return 0


# The service itself.


def unit_text(program, python=sys.executable):
    """Return the systemd unit that starts ``program daemon``."""

    def quoted(value):
        if re.search(r"[\x00-\x1f\x7f]", value):
            raise _Problem("The path of keepassbro has unusual characters.")
        value = value.replace("\\", "\\\\").replace('"', '\\"')
        return '"' + value.replace("%", "%%").replace("$", "$$") + '"'

    return f"""[Unit]
Description=KeePassBro, secret broker for AI agents
Documentation=https://github.com/artemc/KeePassBro

[Service]
ExecStart={quoted(python)} {quoted(program)} daemon
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
LimitCORE=0

[Install]
WantedBy=default.target
"""


def _unit_path():
    base = os.environ.get("XDG_CONFIG_HOME") or "~/.config"
    return Path(base).expanduser() / "systemd" / "user" / _UNIT


def _systemctl(*arguments, check=True):
    try:
        result = subprocess.run(
            ["systemctl", "--user", *arguments], capture_output=True, text=True, timeout=60
        )
    except (OSError, subprocess.TimeoutExpired):
        raise _Problem("systemctl --user does not work here.") from None
    if check and result.returncode:
        raise _Problem(f"systemctl {arguments[0]}: {_safe(result.stderr.strip()[:300])}")
    return result


def _running():
    try:
        return client.request({"op": "status"})
    except (client.AgentUnavailable, client.ClientError):
        return None


def install(database=None):
    if database is not None:
        database = _database_file(database)
    program = os.path.abspath(sys.argv[0])
    if not os.path.isfile(program) or not program.endswith((".pyz", "keepassbro")):
        raise _Problem("Install it from the file keepassbro.pyz.")
    try:
        import keepassbro.daemon  # noqa: F401
    except ImportError as error:
        raise _Problem(
            f"{error}. Install: sudo apt install python3-pykeepass python3-fido2 "
            "python3-http-ece python3-py-vapid"
        ) from None
    active = _systemctl("is-active", "--quiet", _UNIT, check=False).returncode == 0
    if not active and _running() is not None:
        raise _Problem("KeePassBro runs in a terminal. Stop it there with q, then try again.")
    path = _unit_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Not /usr/bin/env or a versioned name: what a restart finds must be plain.
    path.write_text(unit_text(program, "/usr/bin/python3"), encoding="utf-8")
    _systemctl("daemon-reload")
    _systemctl("enable", _UNIT)
    _systemctl("restart", _UNIT)
    deadline = time.monotonic() + _READY_SECONDS
    while _running() is None:
        if time.monotonic() >= deadline:
            raise _Problem("It does not start. See: journalctl --user -u keepassbro")
        time.sleep(0.2)
    if _start_before_login():
        _good("KeePassBro runs and starts with the computer")
    else:
        _good("KeePassBro runs and starts when you log in")
        _warn("To start it with the computer: loginctl enable-linger")
    if sys.stdin.isatty():
        return unlock(database, own_start=True)
    print("Next: keepassbro unlock PATH", file=sys.stderr)
    return 0


def _start_before_login():
    """Let the services of this user run without a login; False if refused."""
    user = str(os.getuid())
    try:
        subprocess.run(["loginctl", "enable-linger", user], capture_output=True, timeout=30)
        shown = subprocess.run(
            ["loginctl", "show-user", user, "-p", "Linger", "--value"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return shown.stdout.strip() == "yes"


def uninstall():
    _systemctl("disable", "--now", _UNIT, check=False)
    _unit_path().unlink(missing_ok=True)
    _systemctl("daemon-reload")
    _good("KeePassBro is stopped and does not start with the computer any more")
    return 0


def main(args):
    """Run one owner command; return its exit code."""
    from keepassbro.harden import check_tracer, harden_process

    try:
        if args.command == "daemon":
            if args.install:
                harden_process()
                check_tracer()
                return install(args.path)
            if args.path is not None:
                raise _Problem("The database goes with --install or unlock.", 2)
            if args.uninstall:
                return uninstall()
            try:
                from keepassbro import daemon
            except ImportError as error:
                raise _Problem(f"{error}. See: keepassbro daemon --install") from None
            return daemon.run()
        if args.command == "status":
            return show_status()
        if args.command == "lock":
            return lock()
        # The password is in the memory of this process for a moment.
        harden_process()
        check_tracer()
        return unlock(args.path) if args.command == "unlock" else devices(args.port)
    except _Problem as problem:
        _say("\u2717", str(problem), term.RED)
        return problem.exit_code
    except RuntimeError as error:
        _say("\u2717", str(error), term.RED)
        return 2
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
