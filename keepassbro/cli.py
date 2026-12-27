import argparse
import base64
import hmac
import json
import math
import os
import signal
from getpass import getpass
from pathlib import Path
import sys
import time

from keepassbro import __version__, client, envfile, hook, term
from keepassbro.audit import default_phone_path


# Exit codes of keepassbro itself, chosen so that they rarely meet those of a
# command: sysexits.h and, for 124 and 127, timeout(1) and the shell.
EXIT_USAGE = 2
EXIT_NO_AGENT = 69
EXIT_INTERNAL = 70
EXIT_TRY_LATER = 75
EXIT_DENIED = 77
EXIT_COMMAND_TIMEOUT = 124
EXIT_NOT_FOUND = 127

_BROKER_ERRORS = {
    "denied": EXIT_DENIED,
    "no_answer": EXIT_TRY_LATER,
    "busy": EXIT_TRY_LATER,
    "locked": EXIT_TRY_LATER,
    "no_device": EXIT_TRY_LATER,
    "grant_ended": EXIT_TRY_LATER,
    "executable_changed": EXIT_TRY_LATER,
    "timeout": EXIT_COMMAND_TIMEOUT,
    "executable_not_found": EXIT_NOT_FOUND,
    "bad_request": EXIT_USAGE,
    "no_such_field": EXIT_USAGE,
    "stopping": EXIT_NO_AGENT,
    "scrub_off": EXIT_NO_AGENT,
    "internal_error": EXIT_INTERNAL,
}
_MAX_IGNORED_NAMES = 10


# A signal repeated within this time must not interrupt the cleanup, which may
# need 4 seconds to stop the running commands.
_FORCED_EXIT_SECONDS = 5


class _AgentSignalExit(BaseException):
    """Stop the broker; not an Exception, so that no handler of request
    errors (socketserver has one) can swallow it.
    """

    def __init__(self, signum):
        self.signum = signum


def _timeout_value(value):
    try:
        timeout = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("timeout must be a number") from None
    if not math.isfinite(timeout) or not 0 <= timeout <= 600:
        raise argparse.ArgumentTypeError("timeout must be between 0 and 600")
    return int(timeout) if timeout.is_integer() else timeout


def _port_value(value):
    if not value.isdecimal() or not 1024 <= int(value) <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1024 and 65535")
    return int(value)


def _parser():
    parser = argparse.ArgumentParser(prog="keepassbro")
    parser.add_argument("--version", action="version", version=f"keepassbro {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    unlock = commands.add_parser(
        "unlock", help="open the database until the computer restarts (owner)"
    )
    unlock.add_argument(
        "path", nargs="?", help="KeePass database file; needed only the first time"
    )
    commands.add_parser("lock", help="close the database now (owner)")
    commands.add_parser("status", help="show if it is locked and what is connected")
    devices = commands.add_parser(
        "devices", help="connect or disconnect a phone or a Mac (owner)"
    )
    devices.add_argument(
        "--port", type=int, help="local port that the proxy of the page uses (8377)"
    )
    daemon = commands.add_parser("daemon", help="run the broker without a terminal")
    service = daemon.add_mutually_exclusive_group()
    service.add_argument(
        "--install", action="store_true", help="start it now and with the computer"
    )
    service.add_argument("--uninstall", action="store_true", help="stop and remove it")
    daemon.add_argument("path", nargs="?", help="with --install: KeePass database file")

    agent = commands.add_parser(
        "agent", help="run the broker in this terminal, with a PIN (owner)"
    )
    agent.add_argument("--db", required=True, help="KeePass database file")
    agent.add_argument(
        "--scrub",
        action="store_true",
        help=(
            "let agents hide issued secrets in other text (keepassbro scrub); "
            "this also lets them test guesses of those secrets"
        ),
    )

    answers = agent.add_mutually_exclusive_group()
    answers.add_argument(
        "--phone",
        metavar="URL",
        help=(
            "connect a phone that will allow requests instead of the PIN; URL is "
            "the HTTPS address of the page, needed only once. Used again, it "
            "forgets the devices connected before"
        ),
    )
    answers.add_argument(
        "--pin",
        action="store_true",
        help="allow with a PIN in this terminal even if a phone is connected",
    )
    agent.add_argument(
        "--phone-port",
        type=_port_value,
        metavar="PORT",
        help=(
            "with --phone: local port of the page, where the HTTPS proxy sends "
            "its requests (default: 8377)"
        ),
    )

    run = commands.add_parser(
        "run",
        help="run a command with secrets after the owner allows it",
        usage=(
            "keepassbro run --why WHY [-e NAME=ENTRY/PATH/FIELD] [--env-file FILE] "
            "[--env NAME] [--root] [--timeout SECONDS] -- COMMAND [ARGUMENT ...]"
        ),
        description=(
            "Ask the owner to allow a command and run it with secrets in its "
            "environment. The command gets a fixed PATH, HOME=/nonexistent and "
            "its own TMPDIR, not the environment of the caller. With --root it "
            "gets HOME=/root and no TMPDIR."
        ),
        epilog=(
            "Limits: command 1000 characters and 15 lines, reason 200 "
            "characters, 8 secrets, 8 --env variables. Put a longer command "
            "into a script file. The exit code is that of the command, or: "
            "2 wrong request, 69 agent not running, 70 internal or connection "
            "error, 75 not run, may be asked again, 77 denied by the owner, "
            "124 command timed out, 127 command not found. keepassbro explains "
            "its own codes on stderr."
        ),
    )
    run.add_argument("--why", required=True, help='what you want to do; the owner reads it after "wants to", so start with a verb: "fetch recent Stripe charges"')
    run.add_argument(
        "-e",
        dest="env_assignments",
        action="append",
        default=[],
        metavar="NAME=ENTRY/PATH/FIELD",
        help="put a KeePass field into an environment variable "
        "(repeatable; without --root, a secret from here or --env-file is needed)",
    )
    run.add_argument(
        "--env-file",
        dest="env_files",
        action="append",
        default=[],
        metavar="FILE",
        help=(
            "take NAME=keepassbro://ENTRY/PATH/FIELD lines from a .env file; its "
            "other variables are passed only with --env NAME (repeatable)"
        ),
    )
    run.add_argument(
        "--env",
        dest="pass_env_names",
        action="append",
        default=[],
        metavar="NAME",
        help=(
            "pass a variable of the env file or the caller, shown to the owner; "
            "use --env HOME if the command needs files from ~ (repeatable)"
        ),
    )
    run.add_argument(
        "--root",
        action="store_true",
        help="run the command as root through sudo; asks the owner every time",
    )
    run.add_argument(
        "--timeout",
        type=_timeout_value,
        default=600,
        metavar="SECONDS",
        help="limit for the command itself, 0-600 (default: 600)",
    )

    commands.add_parser("ls", help="list entry paths and field names, no values")

    scrub = commands.add_parser(
        "scrub",
        help="hide secrets given to earlier commands: stdin to stdout",
        description=(
            "Copy stdin to stdout with secrets that the running agent gave to "
            "commands replaced by [hidden:NAME]. On any problem nothing is "
            "written and the exit code is not 0."
        ),
    )
    scrub.add_argument(
        "--claude-hook",
        action="store_true",
        help="act as a PostToolUse and PostToolUseFailure hook of Claude Code",
    )
    return parser


_PASSWORD_ATTEMPTS = 3
_PIN_ATTEMPTS = 3


def _read_hidden_line(prompt):
    """Read one line without echo; None if it is not valid text.

    A decoding error would carry the typed bytes in its message, so it is
    dropped here instead of reaching the terminal.
    """
    try:
        return getpass(prompt)
    except UnicodeError:
        return None


def _choose_pin():
    """Ask the owner for a new approval PIN twice; return a ``Pin``.

    The typed values are never printed or put into an exception.
    """
    from keepassbro.prompt import PIN_MAX_LENGTH, PIN_MIN_LENGTH, Pin, attempts_left
    from keepassbro.prompt import valid_pin

    for attempt in range(1, _PIN_ATTEMPTS + 1):
        left = _PIN_ATTEMPTS - attempt
        retry = f" ({attempts_left(left)})" if left else ""
        first = _read_hidden_line(
            f"Choose a PIN ({PIN_MIN_LENGTH}-{PIN_MAX_LENGTH} characters, no spaces): "
        )
        if not valid_pin(first):
            first = None
            _status(
                "\u2717",
                f"PIN must be {PIN_MIN_LENGTH}-{PIN_MAX_LENGTH} printable ASCII "
                f"characters without spaces{retry}",
                term.RED,
            )
            continue
        second = _read_hidden_line("Repeat the PIN: ")
        same = (
            second is not None
            and second.isascii()
            and hmac.compare_digest(first, second)
        )
        if same:
            pin = Pin(first)
        first = second = None
        if same:
            _status(
                "\u2713",
                "PIN set. To allow, press y or m, then type the PIN.",
                term.GREEN,
                keys=("y", "m"),
            )
            return pin
        _status("\u2717", f"PINs do not match{retry}", term.RED)
    raise RuntimeError("PIN not set")


def _saved_phone(password, options):
    """Return the connected ``Phone`` or, with --phone, one to connect.

    None means that approvals use the PIN. Raises if a phone is needed but
    cannot be used: falling back to the PIN without a word would let an agent
    choose the weaker way by damaging a file.
    """
    if options.pin:
        return None
    path = default_phone_path()
    if options.phone is None and not path.exists():
        return None
    try:
        from keepassbro.phone import Phone, Store
    except ImportError:
        raise RuntimeError(
            "the phone needs: sudo apt install python3-fido2 python3-http-ece "
            "python3-py-vapid (or use --pin)"
        ) from None
    store = Store(path, password)
    if options.phone is None:
        return Phone(store, store.load())
    return Phone(store, url=options.phone, port=options.phone_port)


def _connect_first_device(phone, verify_password):
    """Wait until the owner connects a device; return its name."""
    from keepassbro.pairing import confirm_device

    def read_password(prompt):
        # None is a line that is not text: a wrong password, not a refusal.
        line = _read_hidden_line(prompt)
        return "\0" if line is None else line

    phone.begin_pairing()
    name = None
    while name is None:
        _status("\u2022", f"Open {phone.url} on your phone", term.CYAN)
        candidate = None
        while candidate is None:
            candidate = phone.wait_candidate(timeout=1)
        name = confirm_device(
            phone,
            candidate,
            verify_password,
            read_password,
            lambda text: print(text, file=sys.stderr, flush=True),
            term.use_color(sys.stderr),
        )
    phone.end_pairing()
    return name


def _password_checker(database):
    """Return a callable that checks a master password.

    ``database`` holds the bytes read at startup. The file must not be read
    again: an agent can replace it with one whose password it knows.
    """
    from pykeepass.exceptions import CredentialsError

    from keepassbro.vault import open_vault

    def verify_password(password):
        try:
            open_vault(database, password)
        except CredentialsError:
            return False
        return True

    return verify_password


def _status(mark, text, code, keys=()):
    color = term.use_color(sys.stderr)
    if keys:
        text = term.paint_keys(text, keys, color)
    print(term.status_line(mark, text, code, color), file=sys.stderr, flush=True)


def _run_agent(options):
    from keepassbro.harden import harden_process, set_parent_death_signal

    harden_process()

    parent_pid = os.getpid()
    terminal_mode = term.terminal_mode(sys.stdin)
    term.save_title(sys.stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    exit_code = 2
    child_pid = os.fork()

    if child_pid:
        def forward_signal(signum, _frame):
            try:
                os.kill(child_pid, signum)
            except ProcessLookupError:
                pass

        previous_handlers = {
            signal.SIGINT: signal.signal(signal.SIGINT, signal.SIG_IGN),
            signal.SIGTERM: signal.signal(signal.SIGTERM, forward_signal),
            signal.SIGHUP: signal.signal(signal.SIGHUP, forward_signal),
            # Ctrl+\ reaches the child too; stay to restore the terminal.
            signal.SIGQUIT: signal.signal(signal.SIGQUIT, signal.SIG_IGN),
        }
        try:
            while True:
                try:
                    _, wait_status = os.waitpid(child_pid, 0)
                    break
                except InterruptedError:
                    continue
            # The child may have been killed before it could do this.
            term.restore_terminal_mode(sys.stdin, terminal_mode)
            term.restore_title(sys.stderr)
        finally:
            for signum, handler in previous_handlers.items():
                signal.signal(signum, handler)

        if os.WIFEXITED(wait_status):
            return os.WEXITSTATUS(wait_status)
        if os.WIFSIGNALED(wait_status):
            return 128 + os.WTERMSIG(wait_status)
        return 2

    # The child never returns to the caller: a fork inside a test runner or
    # any other host process must not continue that host's work.
    try:
        set_parent_death_signal(signal.SIGTERM)
        if os.getppid() != parent_pid:
            os._exit(2)

        stopping_since = None

        def exit_for_signal(signum, _frame):
            nonlocal stopping_since
            now = time.monotonic()
            if stopping_since is not None:
                # A group signal arrives twice, directly and from the parent;
                # the second one must not interrupt the cleanup. A later one
                # means that the cleanup hangs, for example on a terminal
                # stopped with Ctrl+S. The parent restores the terminal.
                if now - stopping_since >= _FORCED_EXIT_SECONDS:
                    os._exit(128 + signum)
                return
            stopping_since = now
            if signum == signal.SIGINT:
                raise KeyboardInterrupt
            raise _AgentSignalExit(signum)

        def continue_after_stop(_signum, _frame):
            # A shell sends SIGCONT along with SIGTERM to a stopped job.
            if stopping_since is None:
                term.hide_input_again()

        signal.signal(signal.SIGINT, exit_for_signal)
        signal.signal(signal.SIGTERM, exit_for_signal)
        signal.signal(signal.SIGHUP, exit_for_signal)
        # A handler, unlike SIG_IGN, is not inherited by approved commands.
        signal.signal(signal.SIGQUIT, exit_for_signal)
        signal.signal(signal.SIGCONT, continue_after_stop)
        # Echo is off from the first prompt to the exit: a PIN typed too early
        # or after a timeout must not stay in the terminal history that an
        # agent can read.
        with term.hidden_input(sys.stdin):
            _agent_child(options)
        exit_code = 0
    except _AgentSignalExit as stop:
        # Set first: printing fails if the terminal window is closed.
        exit_code = 128 + stop.signum
        _status("\u2022", f"keepassbro agent stopped (signal {stop.signum})", term.DIM)
    except KeyboardInterrupt:
        exit_code = 0
    except SystemExit as stop:
        exit_code = stop.code if isinstance(stop.code, int) else 2
    except BaseException as error:
        _status("\u2717", f"keepassbro agent: {error}", term.RED)
    finally:
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        os._exit(exit_code)


def _agent_child(options):
    from keepassbro.harden import check_tracer

    check_tracer()

    from pykeepass.exceptions import CredentialsError

    from keepassbro.audit import Audit
    from keepassbro.broker import default_log_path, serve
    from keepassbro.console import Console
    from keepassbro.grants import Grants
    from keepassbro.prompt import IDLE_KEYS, IDLE_TEXT, IDLE_TITLE, Prompter
    from keepassbro.prompt import attempts_left, count_entries
    from keepassbro.vault import ONCE_TAG, open_vault

    path = Path(options.db).expanduser()
    if not path.is_file():
        raise RuntimeError(f"database not found: {path}")
    # Read once: the vault and the `u` command must use the same content.
    database = path.read_bytes()
    _status("\u2022", f"Database: {path}", term.DIM)

    for attempt in range(1, _PASSWORD_ATTEMPTS + 1):
        password = _read_hidden_line("KeePass master password: ")
        _status("\u2022", "Unlocking database...", term.DIM)
        try:
            if password is None:
                raise CredentialsError
            vault = open_vault(database, password)
            break
        except CredentialsError:
            password = None
            left = _PASSWORD_ATTEMPTS - attempt
            _status(
                "\u2717",
                f"Wrong master password ({attempts_left(left)})"
                if left
                else "Wrong master password",
                term.RED,
            )
    else:
        raise RuntimeError("too many wrong passwords")

    phone = _saved_phone(password, options)
    # PyKeePass keeps its own copy of the password inside the vault, so this
    # only avoids a second one; `u` opens the same bytes with a typed password.
    password = None
    _status("\u2713", f"Database unlocked: {count_entries(len(vault.list()))}", term.GREEN)
    once_entries, unknown_tags = vault.tag_summary()
    if once_entries:
        _status(
            "\u2022",
            f"Entries tagged {ONCE_TAG} (no 15-minute grants): {once_entries}",
            term.DIM,
        )
    if unknown_tags:
        shown_tags = Prompter._safe_text(", ".join(unknown_tags))
        _status(
            "\u26a0",
            f"Unknown tags, ignored: {shown_tags}. Did you mean {ONCE_TAG}?",
            term.YELLOW,
        )

    verify_password = _password_checker(database)
    pin = None
    connected_now = None
    if phone is None:
        pin = _choose_pin()
    else:
        phone.start()
        if phone.connected:
            names = phone.names()
            what = "Device" if len(names) == 1 else "Devices"
            _status("\u2713", f"{what} connected: {', '.join(names)}", term.GREEN)
        else:
            connected_now = _connect_first_device(phone, verify_password)
    prompter = Prompter(input=sys.stdin, output=sys.stderr, pin=pin, phone=phone)
    term.set_title(sys.stderr, IDLE_TITLE)
    grants = Grants()
    log_path = default_log_path()
    audit = Audit(log_path)
    if connected_now:
        audit.write(event="device_connected", device=connected_now)

    def ready(_socket_path):
        _status(
            "\u2022",
            IDLE_TEXT,
            term.CYAN,
            keys=IDLE_KEYS,
        )
        Console(
            prompter,
            grants,
            log_path,
            sys.stderr,
            verify_password=verify_password,
            audit=audit,
        ).start()

    try:
        serve(
            vault,
            prompter=prompter,
            grants=grants,
            audit=audit,
            on_ready=ready,
            scrub=options.scrub,
        )
    except KeyboardInterrupt:
        print(file=sys.stderr)
        _status("\u2022", "keepassbro agent stopped", term.DIM)
        raise


def _run_environment(assignments):
    env = {}
    for assignment in assignments:
        if "=" not in assignment:
            raise ValueError("each -e value must have the form VAR=ref")
        name, reference = assignment.split("=", 1)
        if not name or not reference or "\0" in name or "\0" in reference:
            raise ValueError("each -e value must have the form VAR=ref")
        env[name] = envfile.strip_prefix(reference)
    return env


def _env_files(paths, env, required=True):
    """Add the references of ``paths`` to ``env``; return the other variables."""
    literals = {}
    for path in paths:
        try:
            references, others = envfile.read(path)
        except envfile.EnvFileError as error:
            raise ValueError(f"{path}: {error}") from None
        if not references:
            # Perhaps a wrong file: its "names" may be secrets, so print none.
            raise ValueError(f"{path}: no {envfile.REFERENCE_PREFIX} references")
        for name, reference in references.items():
            if name in env:
                raise ValueError(f"{path}: {name} is already defined")
            env[name] = reference
        literals.update(others)
    for name in literals:
        if name in env:
            raise ValueError(f"{name} is both a secret and a plain variable")
    if required and not env:
        raise ValueError(
            "no secrets: use --root, -e NAME=ENTRY/PATH/FIELD or an --env-file with "
            f"NAME={envfile.REFERENCE_PREFIX}ENTRY/PATH/FIELD lines"
        )
    return literals


def _report_ignored(literals, passed):
    """Name the plain variables of the env files that the command will not get."""
    # A line of base64 looks like a name with an empty value.
    ignored = [
        name
        for name, value in literals.items()
        if name not in passed and value.strip("=")
    ]
    if not ignored:
        return
    names = ", ".join(ignored[:_MAX_IGNORED_NAMES])
    if len(ignored) > _MAX_IGNORED_NAMES:
        names += f" and {len(ignored) - _MAX_IGNORED_NAMES} more"
    print(
        f"keepassbro run: not passed from the env file (use --env NAME): {names}",
        file=sys.stderr,
    )


def _pass_environment(names, literals):
    pass_env = {}
    for name in names:
        if name in literals:
            pass_env[name] = literals[name]
            continue
        if name not in os.environ:
            visible_name = name.encode("unicode_escape").decode("ascii")
            raise ValueError(f"environment variable is not set: {visible_name}")
        pass_env[name] = os.environ[name]
    return pass_env


def _write_bytes(stream, data):
    binary_stream = getattr(stream, "buffer", None)
    if binary_stream is not None:
        binary_stream.write(data)
        binary_stream.flush()
        return
    encoding = getattr(stream, "encoding", None) or "utf-8"
    stream.write(data.decode(encoding, errors="replace"))
    stream.flush()


def _silence_broken_stream(stream, name):
    try:
        stream_fd = stream.fileno()
        null_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null_fd, stream_fd)
        finally:
            os.close(null_fd)
    except (AttributeError, OSError, ValueError):
        setattr(sys, name, None)


def _write_output(name, data):
    try:
        _write_bytes(getattr(sys, name), data)
    except BrokenPipeError:
        _silence_broken_stream(getattr(sys, name), name)
        return False
    return True


def _broker_error(response):
    """Print the broker's explanation; return the exit code for it."""
    error = response.get("error")
    message = response.get("message")
    if isinstance(error, str) and error in _BROKER_ERRORS:
        text = message if isinstance(message, str) and message else error
    elif isinstance(message, str) and message:
        text = message
    else:
        text = "keepassbro agent returned an error"
    print(f"keepassbro: {text}", file=sys.stderr)
    return _BROKER_ERRORS.get(error, EXIT_INTERNAL) if isinstance(error, str) else EXIT_INTERNAL


def _run_command(args, command_argv):
    try:
        env = _run_environment(args.env_assignments)
        literals = _env_files(args.env_files, env, required=not args.root)
        pass_env = _pass_environment(args.pass_env_names, literals)
        _report_ignored(literals, pass_env)
        response = client.run(
            args.why,
            env,
            command_argv,
            timeout=args.timeout,
            pass_env=pass_env,
            root=args.root,
        )
    except ValueError as error:
        print(f"keepassbro run: {error}", file=sys.stderr)
        return EXIT_USAGE
    except client.AgentUnavailable:
        print("keepassbro is not running; ask the owner to start it", file=sys.stderr)
        return EXIT_NO_AGENT
    except client.ClientError:
        print(
            "keepassbro run: communication error with keepassbro agent; "
            "the command may have run",
            file=sys.stderr,
        )
        return EXIT_INTERNAL
    except OSError:
        print("keepassbro run: cannot determine current directory", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print(
            "keepassbro run: wait interrupted; the command may still run",
            file=sys.stderr,
        )
        return 130

    if not response["ok"]:
        return _broker_error(response)
    try:
        stdout = base64.b64decode(response["stdout_b64"], validate=True)
        stderr = base64.b64decode(response["stderr_b64"], validate=True)
        exit_code = response["exit"]
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        print("keepassbro run: invalid response from keepassbro agent", file=sys.stderr)
        return EXIT_INTERNAL

    stdout_ok = _write_output("stdout", stdout)
    stderr_ok = _write_output("stderr", stderr)
    if response.get("truncated") is True:
        warning = "keepassbro: output truncated\n".encode("utf-8")
        if stderr and not stderr.endswith(b"\n"):
            warning = b"\n" + warning
        stderr_ok = _write_output("stderr", warning) and stderr_ok
    if response.get("agent_stopping") is True:
        print(
            "keepassbro: KeePassBro is stopping and may have stopped the command",
            file=sys.stderr,
        )
    if not stdout_ok or not stderr_ok:
        return 1
    return 128 - exit_code if exit_code < 0 else exit_code


def _list_entries():
    try:
        response = client.ls()
    except client.AgentUnavailable:
        print("keepassbro is not running; ask the owner to start it", file=sys.stderr)
        return EXIT_NO_AGENT
    except client.ClientError:
        print("keepassbro ls: communication error with keepassbro agent", file=sys.stderr)
        return EXIT_INTERNAL

    if not response["ok"]:
        return _broker_error(response)
    entries = response.get("entries")
    if not isinstance(entries, list):
        print("keepassbro ls: invalid response from keepassbro agent", file=sys.stderr)
        return EXIT_INTERNAL
    addresses = []
    for entry in entries:
        if not isinstance(entry, dict):
            print("keepassbro ls: invalid response from keepassbro agent", file=sys.stderr)
            return EXIT_INTERNAL
        path = entry.get("path")
        fields = entry.get("fields")
        if (
            not isinstance(path, str)
            or not isinstance(fields, list)
            or not all(isinstance(field, str) for field in fields)
        ):
            print("keepassbro ls: invalid response from keepassbro agent", file=sys.stderr)
            return EXIT_INTERNAL
        addresses.extend(f"{path}/{field}" for field in fields)
    if addresses:
        sys.stdout.write("".join(f"{address}\n" for address in addresses))
        sys.stdout.flush()
    return 0


def _scrub_filter():
    """Copy stdin to stdout with issued secrets hidden, or write nothing."""
    data = sys.stdin.buffer.read(client.MAX_SCRUB_BYTES + 1)
    if len(data) > client.MAX_SCRUB_BYTES:
        print(
            f"keepassbro scrub: input is over {client.MAX_SCRUB_BYTES // 1024} KiB",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        response = client.scrub([data])
    except client.AgentUnavailable:
        print("keepassbro is not running; ask the owner to start it", file=sys.stderr)
        return EXIT_NO_AGENT
    except client.ClientError:
        print("keepassbro scrub: communication error with keepassbro agent", file=sys.stderr)
        return EXIT_INTERNAL
    if not response["ok"]:
        return _broker_error(response)
    masked = response["texts"][0]
    return 0 if _write_output("stdout", data if masked is None else masked) else 1


def _scrub_hook():
    try:
        answer = hook.answer(sys.stdin.buffer.read())
    except ValueError as error:
        print(f"keepassbro scrub: {error}", file=sys.stderr)
        return 1  # Claude Code shows it and goes on; 2 would mean "block".
    if answer is not None:
        _write_output("stdout", json.dumps(answer).encode("ascii") + b"\n")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command_argv = None
    if argv and argv[0] == "run":
        try:
            separator = argv.index("--", 1)
        except ValueError:
            separator = None
        if separator is None:
            args = _parse_args(argv)
            if args is None:
                return 0
            _parser().error("run requires '-- cmd...' after its options")
        args = _parse_args(argv[:separator])
        if args is None:
            return 0
        command_argv = argv[separator + 1 :]
        if not command_argv:
            _parser().error("run requires a command after '--'")
        argv = argv[:separator]

    else:
        args = _parse_args(argv)
        if args is None:
            return 0
    if args.command == "agent":
        if args.phone_port is not None and args.phone is None:
            _parser().error("--phone-port needs --phone")
        try:
            agent_status = _run_agent(args)
        except KeyboardInterrupt:
            return 0
        except Exception as error:
            _status("\u2717", f"keepassbro agent: {error}", term.RED)
            return 2
        return 0 if agent_status is None else agent_status
    if args.command in ("daemon", "unlock", "lock", "status", "devices"):
        from keepassbro import owner

        return owner.main(args)
    if args.command == "run":
        return _run_command(args, command_argv)
    if args.command == "scrub":
        return _scrub_hook() if args.claude_hook else _scrub_filter()
    return _list_entries()


def entry_point():
    """Start of ``keepassbro.pyz``: zipapp ignores what the function returns."""
    sys.exit(main())


def _parse_args(argv):
    try:
        return _parser().parse_args(argv)
    except SystemExit as error:
        if error.code == 0:
            return None
        raise
