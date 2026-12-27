"""Unix-socket broker for approved KeePass-backed command execution."""

import base64
import binascii
import errno
import functools
import json
import math
import os
from pathlib import Path
import re
import secrets as random_secrets
import shlex
import shutil
import socket
import socketserver
import stat
import struct
import sys
import tempfile
import threading
import time

from keepassbro import audit as audit_module
from keepassbro import origin
from keepassbro import runner as runner_module
from keepassbro.grants import Grants
from keepassbro.leftovers import RUN_ID_NAME, stop_marked
from keepassbro.mask import MIN_SECRET_LENGTH, longest_match, mask, mask_found
from keepassbro.prompt import LOCKED_TEXT, Prompter
from keepassbro.protocol import MAX_COMMAND_CHARS, MAX_COMMAND_LINES
from keepassbro.protocol import MAX_PASS_ENV_COUNT, MAX_PASS_ENV_VALUE_CHARS
from keepassbro.protocol import GRANT_MINUTES, MAX_ENV_NAME_CHARS
from keepassbro.protocol import MAX_REASON_CHARS, MAX_SECRET_COUNT
from keepassbro.protocol import MAX_SECRET_REFERENCE_CHARS
from keepassbro.root import HOME as ROOT_HOME, RootRun, stop_all
from keepassbro.script import identify
from keepassbro.term import DIM, GREEN, RED, YELLOW, status_line, use_color
from keepassbro.vault import Ambiguous, NoSuchEntry, NoSuchField


_MAX_REQUEST_BYTES = 1024 * 1024
_MAX_OUTPUT_BYTES = 1024 * 1024
_DEFAULT_TIMEOUT = 600
MAX_TIMEOUT = 600
MAX_WAITING_REQUESTS = 20
_SHUTDOWN_SECONDS = 4
_REQUEST_TIMEOUT_SECONDS = 10.0
_DRAIN_TIMEOUT_SECONDS = 1.0
_DRAIN_CHUNK_BYTES = 64 * 1024
_MAX_DRAIN_BYTES = 4 * _MAX_REQUEST_BYTES
_GRANT_SECONDS = GRANT_MINUTES * 60
MAX_SCRUB_TEXTS = 1000
# Anyone who can ask for a scrub can test guesses of an issued value, so
# values short enough to be guessed are left out.
MIN_SCRUB_SECRET_LENGTH = 12
# These fields are often common words, which must stay readable in files.
_UNSCRUBBED_FIELDS = frozenset({"username", "url"})
_SCRUB_WAIT_SECONDS = 5
_COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_DEFAULT_HOME = "/nonexistent"
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_BLOCKED_ENV_NAMES = frozenset(
    {
        "BASH_ENV",
        "BASHOPTS",
        "CURL_CA_BUNDLE",
        "CURL_HOME",
        "EDITOR",
        "ENV",
        "GCONV_PATH",
        "GEM_HOME",
        "GEM_PATH",
        "GLIBC_TUNABLES",
        "GNUPGHOME",
        "IFS",
        "JAVA_TOOL_OPTIONS",
        "LANG",
        "LESSOPEN",
        "LOCPATH",
        "NLSPATH",
        "NODE_COMPILE_CACHE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "PAGER",
        RUN_ID_NAME,
        "PATH",
        "PROMPT_COMMAND",
        "PS4",
        "REQUESTS_CA_BUNDLE",
        "SHELLOPTS",
        "SSLKEYLOGFILE",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
        "SUDO_ASKPASS",
        "TMPDIR",
        "TZ",
        "VISUAL",
        "WGETRC",
        "XDG_CONFIG_HOME",
    }
)
_Ucred = struct.Struct("3i")


def _error(code, message):
    return {"ok": False, "error": code, "message": message}


def _proc_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as source:
            raw = source.read()
    except OSError:
        return []
    return [
        part.decode("utf-8", errors="replace")
        for part in raw.split(b"\0")
        if part
    ]


def _parent_cmdline(pid):
    """Return the peer process parent's argv, or an empty list if unavailable."""
    try:
        with open(f"/proc/{pid}/stat", "rt", encoding="ascii") as source:
            stat_line = source.read()
        # The command name is parenthesized and may itself contain spaces or ')'.
        fields_after_comm = stat_line.rsplit(")", 1)[1].split()
        parent_pid = int(fields_after_comm[1])
    except (OSError, IndexError, ValueError):
        return []
    if parent_pid <= 0:
        return []
    return _proc_cmdline(parent_pid)


def _peer_credentials(connection):
    if not hasattr(socket, "SO_PEERCRED"):
        raise OSError("peer credentials are unavailable")
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _Ucred.size)
    return _Ucred.unpack(raw[:_Ucred.size])


def _valid_string(value, *, allow_empty=True):
    if not isinstance(value, str) or (not allow_empty and not value) or "\0" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _resolve_executable(argv0, cwd):
    """Resolve argv[0] using the fixed command PATH or request working dir."""
    if "/" in argv0:
        candidate = argv0 if os.path.isabs(argv0) else os.path.join(cwd, argv0)
    else:
        candidate = shutil.which(argv0, path=_COMMAND_PATH)
        if candidate is None:
            return None

    resolved = os.path.realpath(candidate)
    if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        return None
    return resolved


def _valid_environment_name(name):
    if not isinstance(name, str) or _ENV_NAME.fullmatch(name) is None:
        return False
    if name in _BLOCKED_ENV_NAMES:
        return False
    if (
        name.startswith(
            ("LD_", "BASH_", "LC_", "OPENSSL_", "PYTHON", "PERL", "RUBY", "GIT_")
        )
        or name.upper().endswith("_PROXY")
    ):
        return False
    return True


def _normalize_cwd(cwd):
    if cwd is None:
        cwd = os.getcwd()
    if not os.path.isabs(cwd):
        return None
    return os.path.realpath(cwd)


def _executable_identity(executable):
    try:
        info = os.stat(executable)
    except OSError:
        return None
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _validate_run_request(request):
    why = request.get("why")
    env = request.get("env")
    pass_env = request.get("pass_env", {})
    argv = request.get("argv")
    cwd = request.get("cwd")
    timeout = request.get("timeout", _DEFAULT_TIMEOUT)
    root = request.get("root", False)

    if not _valid_string(why):
        return None
    if not isinstance(root, bool):
        return None
    if not isinstance(env, dict) or not (env or root):
        return None
    if not isinstance(argv, list) or not argv or not all(
        _valid_string(arg) for arg in argv
    ) or not argv[0]:
        return None
    if cwd is not None and not _valid_string(cwd):
        return None
    if not isinstance(pass_env, dict):
        return None
    for name, value in pass_env.items():
        if (
            not _valid_environment_name(name)
            or not _valid_string(value)
        ):
            return None
    for name, reference in env.items():
        if (
            not _valid_environment_name(name)
            or not _valid_string(reference, allow_empty=False)
        ):
            return None
    if set(pass_env) & set(env):
        return None
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return None
    if timeout < 0 or timeout > MAX_TIMEOUT or not math.isfinite(timeout):
        return None

    return {
        "why": why,
        "env": env,
        "pass_env": pass_env,
        "argv": argv,
        "cwd": cwd,
        "timeout": timeout,
        "root": root,
    }


def _run_request_limit_error(values):
    """Return a safe explanation when a valid request exceeds prompt limits."""
    for name in (*values["env"], *values["pass_env"]):
        if len(name) > MAX_ENV_NAME_CHARS:
            return "environment_name_length", (
                "environment variable name exceeds the "
                f"{MAX_ENV_NAME_CHARS}-character limit; shorten the name"
            )

    command = Prompter._safe_command_text(shlex.join(values["argv"]))
    if len(command) > MAX_COMMAND_CHARS:
        return "command_length", (
            f"command exceeds the {MAX_COMMAND_CHARS}-character limit; "
            "move the command to a file"
        )
    command_lines = command.count("\n") + 1
    if command_lines > MAX_COMMAND_LINES:
        return "command_lines", (
            f"command exceeds the {MAX_COMMAND_LINES}-line limit; "
            "move the command to a file"
        )

    reason = Prompter._safe_text(values["why"])
    if len(reason) > MAX_REASON_CHARS:
        return "reason_length", (
            f"reason exceeds the {MAX_REASON_CHARS}-character limit; "
            "shorten the reason"
        )
    if len(values["env"]) > MAX_SECRET_COUNT:
        return "secret_count", (
            f"request exceeds the {MAX_SECRET_COUNT}-secret limit; reduce the secrets"
        )
    for reference in values["env"].values():
        if len(Prompter._safe_text(reference)) > MAX_SECRET_REFERENCE_CHARS:
            return "secret_reference_length", (
                "secret reference exceeds the "
                f"{MAX_SECRET_REFERENCE_CHARS}-character limit; shorten the reference"
            )

    pass_env = values["pass_env"]
    if len(pass_env) > MAX_PASS_ENV_COUNT:
        return "pass_env_count", (
            f"request exceeds the {MAX_PASS_ENV_COUNT}-variable --env limit; "
            "reduce the variables"
        )
    pass_env_value_chars = sum(
        len(Prompter._safe_text(value)) for value in pass_env.values()
    )
    if pass_env_value_chars > MAX_PASS_ENV_VALUE_CHARS:
        return "pass_env_value_length", (
            "combined --env values exceed the "
            f"{MAX_PASS_ENV_VALUE_CHARS}-character limit; shorten the values"
        )
    return None


class Broker:
    """Resolve requests, ask the owner, run approved commands, and audit.

    The temporary ``TMPDIR`` is private to the broker-created directory, but a
    same-uid requester can still observe and race writes to it before exec.
    """

    def __init__(self, vault, prompter=None, grants=None, audit=None, runner=None, scrub=False):
        self.vault = vault
        self.prompter = (
            # Without a PIN this prompter can only deny.
            Prompter(input=sys.stdin, output=sys.stderr)
            if prompter is None
            else prompter
        )
        self.grants = Grants() if grants is None else grants
        self.audit = (
            audit_module.Audit(default_log_path()) if audit is None else audit
        )
        self.runner = runner_module.run if runner is None else runner
        self._audit_lock = threading.Lock()
        self._request_number_lock = threading.Lock()
        self._request_number = 0
        self._local = threading.local()
        # Each waiting request holds a script snapshot in memory.
        self._waiting = threading.BoundedSemaphore(MAX_WAITING_REQUESTS)
        # Run id -> TMPDIR of the commands that may be running.
        self._runs = {}
        self._runs_changed = threading.Condition()
        self._stopping = False
        self._root_left = []  # Root runs that could not be stopped.
        # Reference -> (variable name, value) of the secrets given to commands.
        self._scrub_enabled = scrub
        self._issued = {}
        self._issued_lock = threading.Lock()
        self._scrub_reported = set()
        self._scrub_lock = threading.Lock()

    def _next_request_number(self):
        with self._request_number_lock:
            self._request_number += 1
            return self._request_number

    def _write_audit(self, **record):
        # ThreadingUnixStreamServer can execute several requests concurrently.
        with self._audit_lock:
            self.audit.write(**record)

    def _audit_rejection(self, pid, code):
        self._write_audit(pid=pid, error=code)

    def _status(self, symbol, text, code):
        if getattr(self._local, "shown", False):
            request_number = self._local.request_number
            try:
                self.prompter.status(symbol, f"#{request_number} {text}", code)
            except OSError:
                pass  # A closed terminal must not hide the result from the agent.

    def delivered(self, sent):
        """Tell the owner whether the agent got the answer, then go idle."""
        if not getattr(self._local, "shown", False):
            return
        if not sent:
            self._status(
                "\u2717", "Agent disconnected - response not delivered", RED
            )
        self._local.shown = False
        self.prompter.idle(self._local.request_number)

    def _refuse_locked(self, prompt_request):
        """Deny without a question while approvals are locked after bad PINs."""
        self._local.shown = False
        self._audit_run(
            prompt_request,
            decision="deny",
            exit_code=None,
            granted=False,
            locked=True,
        )
        self.prompter.rejected(
            prompt_request["request_number"],
            LOCKED_TEXT,
        )
        return _error("denied", "blocked after wrong PINs; do not repeat, ask the owner")

    def _reject_limited_request(
        self, pid, request_number, limit_name, message, code="bad_request"
    ):
        self._write_audit(pid=pid, error=code, limit=limit_name)
        self.prompter.rejected(request_number, message)
        return _error(code, message)

    def _begin_run(self, run_id, temporary_directory, root_run=None):
        """Register a command about to start; False if the broker is stopping."""
        with self._runs_changed:
            if self._stopping:
                return False
            self._runs[run_id] = (temporary_directory, root_run)
            if root_run is not None:
                root_run.open_gate()
            self._local.run_id = run_id
            return True

    def _end_run(self):
        run_id = getattr(self._local, "run_id", None)
        self._local.run_id = None
        with self._runs_changed:
            self._runs.pop(run_id, None)
            self._runs_changed.notify_all()

    def _report_leftovers(self, stopped, outcome):
        """Tell the owner about processes that the finished command left."""
        if stopped and not self._stopping:
            plural = "" if stopped == 1 else "es"
            self._status(
                "\u2022", f"Stopped {stopped} leftover process{plural}", YELLOW
            )
        if outcome.remaining:
            self._status(
                "\u26a0",
                f"Leftover processes still running: {outcome.remaining}",
                RED,
            )
        if not outcome.checked:
            self._status("\u26a0", "Leftover processes could not be checked", RED)

    def shutdown(self):
        """Start no more commands, stop the running ones, remove their files.

        Request threads finish their own runs, audit included; what is not
        finished in time is cleaned up here. Returns True if commands run as
        root may still be running.
        """
        deadline = time.monotonic() + _SHUTDOWN_SECONDS
        with self._runs_changed:
            self._stopping = True
        runs = {}
        root_runs = []

        def stop_root(runs, limit):
            try:
                stop_all(runs, limit)
            except Exception:
                pass  # What still runs is looked up at the end.

        try:
            while True:
                with self._runs_changed:
                    runs = dict(self._runs)
                left = deadline - time.monotonic()
                if not runs or left <= 0:
                    break
                root_runs += [
                    run
                    for _directory, run in runs.values()
                    if run and run not in root_runs
                ]
                # Both kinds get the whole time that is left.
                stopper = threading.Thread(
                    target=stop_root, args=(root_runs, min(left, 3)), daemon=True
                )
                stopper.start()
                stop_marked(
                    [run_id for run_id, (_, run) in runs.items() if not run],
                    min(left, 3),
                )
                stopper.join(max(deadline - time.monotonic(), 0))
                with self._runs_changed:
                    if self._runs:
                        self._runs_changed.wait(0.1)
        finally:
            for temporary_directory, _root_run in runs.values():
                shutil.rmtree(temporary_directory, ignore_errors=True)
        return any(run.may_run() for run in (*root_runs, *self._root_left))

    def _remember_issued(self, references, secrets):
        """Keep what a started command got, for later ``scrub`` requests."""
        if not self._scrub_enabled:
            return
        with self._issued_lock:
            for name, reference in references.items():
                if (
                    len(secrets[name]) >= MIN_SCRUB_SECRET_LENGTH
                    and reference.rsplit("/", 1)[1] not in _UNSCRUBBED_FIELDS
                ):
                    self._issued[reference] = (name, secrets[name])

    def _scrub(self, request, pid, parent_cmdline):
        """Hide issued secrets in texts that the agent is about to read.

        With ``exposed`` the agent reads them anyway, so the owner is warned.
        """
        if not self._scrub_enabled:
            return _error(
                "scrub_off", "scrub is off; it needs: keepassbro agent --db FILE --scrub"
            )
        encoded = request.get("texts")
        exposed = request.get("exposed", False)
        try:
            if (
                not isinstance(exposed, bool)
                or not isinstance(encoded, list)
                or len(encoded) > MAX_SCRUB_TEXTS
                or not all(isinstance(text, str) for text in encoded)
            ):
                raise ValueError
            texts = [base64.b64decode(text, validate=True) for text in encoded]
        except (binascii.Error, ValueError):
            self._audit_rejection(pid, "bad_request")
            return _error("bad_request", "invalid request")

        with self._issued_lock:
            issued = dict(self._issued)
        if not issued:
            return {"ok": True, "texts": [None] * len(texts), "hidden": []}
        references = list(issued)
        names = [name for name, _ in issued.values()]
        values = [value for _, value in issued.values()]
        # Masking needs the processor; one at a time keeps questions quick.
        if not self._scrub_lock.acquire(timeout=_SCRUB_WAIT_SECONDS):
            return _error("busy", "too many scrub requests; try again later")
        found = set()
        try:
            masked = []
            for text in texts:
                result, hits = mask_found(text, values, names=names)
                masked.append(
                    base64.b64encode(result).decode("ascii") if hits else None
                )
                found |= hits
        finally:
            self._scrub_lock.release()

        hidden = sorted({names[index] for index in found})
        if found:
            found_references = {references[index] for index in found}
            self._write_audit(
                op="scrub",
                pid=pid,
                parent_cmdline=(
                    parent_cmdline
                    if parent_cmdline is not None
                    else _parent_cmdline(pid)
                ),
                found=sorted(found_references),
                exposed=exposed,
            )
            with self._issued_lock:
                new = {(ref, exposed) for ref in found_references}
                new -= self._scrub_reported
                self._scrub_reported |= new
            if new:
                shown = ", ".join(sorted(ref for ref, _ in new))
                text = (
                    f"The agent has seen a secret, change it: {shown}"
                    if exposed
                    else f"Hidden in text for the agent: {shown}"
                )
                try:
                    self.prompter.status(
                        "\u26a0",
                        f"{text} (repeats are only in the log)",
                        RED if exposed else YELLOW,
                        urgent=exposed,
                    )
                    self.prompter.idle()
                except OSError:
                    pass  # A closed terminal must not stop the hiding.
        return {"ok": True, "texts": masked, "hidden": hidden}

    def handle(self, request, pid, parent_cmdline=None):
        """Answer one request; see ``keepassbro.protocol``."""
        try:
            return self._handle(request, pid, parent_cmdline)
        finally:
            self._end_run()

    def _handle(self, request, pid, parent_cmdline):
        self._local.shown = False
        self._local.request_number = None
        if not isinstance(request, dict):
            self._audit_rejection(pid, "bad_request")
            return _error("bad_request", "invalid request")
        operation = request.get("op")
        if operation == "ls":
            entries = self.vault.list()
            self._write_audit(
                op="ls",
                pid=pid,
                parent_cmdline=(
                    parent_cmdline
                    if parent_cmdline is not None
                    else _parent_cmdline(pid)
                ),
                entries=len(entries),
            )
            return {"ok": True, "entries": entries}
        if operation == "scrub":
            return self._scrub(request, pid, parent_cmdline)
        if operation != "run":
            self._audit_rejection(pid, "bad_request")
            return _error("bad_request", "invalid request")

        values = _validate_run_request(request)
        if values is None:
            self._audit_rejection(pid, "bad_request")
            return _error("bad_request", "invalid request")

        request_number = self._next_request_number()
        self._local.request_number = request_number
        limit_error = _run_request_limit_error(values)
        if limit_error is not None:
            limit_name, message = limit_error
            return self._reject_limited_request(
                pid, request_number, limit_name, message
            )

        normalized_cwd = _normalize_cwd(values["cwd"])
        if normalized_cwd is None or not _valid_string(
            normalized_cwd, allow_empty=False
        ):
            self._audit_rejection(pid, "bad_request")
            return _error("bad_request", "invalid request")
        values["cwd"] = normalized_cwd

        executable = _resolve_executable(
            values["argv"][0], values["cwd"]
        )
        if executable is None:
            self._audit_rejection(pid, "executable_not_found")
            return _error(
                "executable_not_found", "command not found; give its full path"
            )
        executable_identity = _executable_identity(executable)
        if executable_identity is None:
            self._audit_rejection(pid, "executable_not_found")
            return _error(
                "executable_not_found", "command not found; give its full path"
            )

        references = values["env"]
        secrets = {}
        try:
            for name, reference in references.items():
                secrets[name] = self.vault.resolve(reference)
            once_only = [
                name
                for name, reference in references.items()
                if self.vault.asks_every_time(reference)
            ]
        except (Ambiguous, NoSuchEntry, NoSuchField):
            # Never echo a ref or a vault exception to the requesting process.
            self._audit_rejection(pid, "no_such_field")
            return _error("no_such_field", "no such secret; list the names: keepassbro ls")

        fields = frozenset(references.values())
        argv = tuple(values["argv"])
        cwd = values["cwd"]
        peer_cmdline = (
            parent_cmdline
            if parent_cmdline is not None
            else _parent_cmdline(pid)
        )
        script, grant_allowed = identify(
            argv, executable, cwd, {*values["pass_env"], *values["env"]}
        )
        root = values["root"]
        # What runs as root is asked every time.
        code_known = grant_allowed
        grant_allowed = code_known and not root
        script_key = script.key if script else None
        grant_identity = (executable_identity, script_key)
        prompt_request = {
            "pid": pid,
            "parent_cmdline": peer_cmdline,
            "cwd": values["cwd"],
            "exe": executable,
            "why": values["why"],
            "env": references,
            "pass_env": values["pass_env"],
            "argv": values["argv"],
            "warning": None,
            "script": script,
            "grant_allowed": grant_allowed,
            "code_known": code_known,
            "root": root,
            "once_only": once_only,
            "request_number": request_number,
        }
        # A script has its own line in the question and is bound by content.
        if (script is None or script.path != executable) and (
            os.access(executable, os.W_OK)
            or os.access(os.path.dirname(executable), os.W_OK)
        ):
            prompt_request["warning"] = (
                "the agent can replace this program, even after you allow it"
            )

        # While approvals are locked, 15-minute grants do not apply either.
        if self.prompter.locked:
            return self._refuse_locked(prompt_request)
        granted = not root and self.grants.check(
            fields,
            argv,
            cwd,
            executable,
            grant_identity,
            pass_env=values["pass_env"],
        )
        if granted:
            self._local.shown = True
            decision = "grant"
            self.prompter.notify_granted(prompt_request)
        elif self._waiting.acquire(blocking=False):
            self._local.shown = True
            try:
                prompt_request["agent"] = origin.agent_name(pid)
                prompt_request["place"] = origin.place(cwd)
                decision = self.prompter.ask(prompt_request)
            finally:
                self._waiting.release()
        else:
            return self._reject_limited_request(
                pid,
                request_number,
                "waiting_requests",
                "too many requests are waiting for the owner; try again later",
                code="busy",
            )
        if decision == "locked":
            return self._refuse_locked(prompt_request)
        if decision not in {"once", "grant"}:
            self._audit_run(
                prompt_request,
                decision="deny",
                exit_code=None,
                granted=granted,
                bad_pin=decision == "bad_pin",
                prompt_timeout=decision == "timeout",
            )
            if decision == "bad_pin" and self.prompter.locked:
                self._write_audit(event="approvals_locked")
            if decision == "timeout":
                return _error("no_answer", "the owner did not answer in time")
            return _error("denied", "the owner denied it; do not repeat, ask the owner")
        if decision == "grant" and not granted:
            self.grants.add(
                fields,
                argv,
                cwd,
                executable,
                ttl=_GRANT_SECONDS,
                exe_identity=grant_identity,
                pass_env=values["pass_env"],
            )

        short_refs = [
            references[name]
            for name, secret in secrets.items()
            if len(secret) < MIN_SECRET_LENGTH
        ]
        for reference in short_refs:
            self._write_audit(
                warning="short_secret_not_masked",
                ref=reference,
            )

        # An occurrence cut off by the limit starts in the last ``tail`` bytes.
        tail = longest_match(list(secrets.values()))
        output_limit = _MAX_OUTPUT_BYTES + tail
        command_home = values["pass_env"].get(
            "HOME", ROOT_HOME if root else _DEFAULT_HOME
        )
        if command_home == _DEFAULT_HOME:
            try:
                default_home_exists = os.path.lexists(_DEFAULT_HOME)
            except OSError:
                default_home_exists = True
            if default_home_exists:
                self._audit_run(
                    prompt_request,
                    decision=decision,
                    exit_code=None,
                    granted=granted,
                    timed_out=None,
                    runner_error=True,
                )
                self._status(
                    "\u2717", f"HOME {command_home} exists - not run", RED
                )
                return _error("internal_error", "request could not be completed")

        try:
            temporary_directory = tempfile.mkdtemp(prefix="keepassbro-")
        except OSError:
            self._audit_run(
                prompt_request,
                decision=decision,
                exit_code=None,
                granted=granted,
                timed_out=None,
                runner_error=True,
            )
            self._status("\u2717", "Command could not be started", RED)
            return _error("internal_error", "request could not be completed")

        try:
            os.chmod(temporary_directory, 0o700)
            command_env = {
                "PATH": _COMMAND_PATH,
                "HOME": command_home,
                "TMPDIR": temporary_directory,
            }
            for name, value in os.environ.items():
                if (
                    name in {"USER", "LOGNAME", "LANG", "TZ"}
                    or name.startswith("LC_")
                ):
                    command_env[name] = value
            if root:
                command_env.update(USER="root", LOGNAME="root")
                # Root must not write into a directory of the agent's user.
                del command_env["TMPDIR"]
            command_env.update(values["pass_env"])
            command_env.update(secrets)
            run_id = random_secrets.token_hex(16)
            command_env[RUN_ID_NAME] = run_id
            root_run = RootRun(run_id, temporary_directory) if root else None

            if _executable_identity(executable) != executable_identity:
                self._audit_run(
                    prompt_request,
                    decision=decision,
                    exit_code=None,
                    granted=granted,
                    executable_changed=True,
                )
                self._status(
                    "\u2717", "Executable changed after it was allowed - not run", RED
                )
                return _error(
                    "executable_changed",
                    "requested executable changed after it was allowed",
                )
            current_script, current_allowed = identify(
                argv, executable, cwd, {*values["pass_env"], *values["env"]}
            )
            current_key = current_script.key if current_script else None
            if (current_key, current_allowed) != (script_key, code_known):
                self._audit_run(
                    prompt_request,
                    decision=decision,
                    exit_code=None,
                    granted=granted,
                    executable_changed=True,
                )
                self._status(
                    "\u2717", "Script changed after it was allowed - not run", RED
                )
                return _error(
                    "executable_changed",
                    "requested script changed after it was allowed",
                )
            if decision == "grant" and not self.grants.check(
                fields,
                argv,
                cwd,
                executable,
                grant_identity,
                pass_env=values["pass_env"],
            ):
                self._audit_run(
                    prompt_request,
                    decision=decision,
                    exit_code=None,
                    granted=granted,
                    grant_revoked_or_expired=True,
                )
                self._status("\u2717", "15-minute grant expired or was revoked - not run", RED)
                return _error("grant_ended", "the 15-minute grant ended; ask again")
            if self.prompter.locked:
                self._audit_run(
                    prompt_request,
                    decision=decision,
                    exit_code=None,
                    granted=granted,
                    locked=True,
                )
                self._status("\u2717", "Locked after wrong PINs - not run", RED)
                return _error("denied", "the owner denied it; do not repeat, ask the owner")
            # Printing can block on a stopped terminal, so nothing is printed
            # between the registration of the run and its start.
            self._status("\u2022", "Running the command...", DIM)
            if not self._begin_run(run_id, temporary_directory, root_run):
                self._audit_run(
                    prompt_request,
                    decision=decision,
                    exit_code=None,
                    granted=granted,
                    broker_stopping=True,
                )
                return _error("stopping", "KeePassBro is stopping; the command was not run")
            self._audit_run(
                prompt_request,
                decision=decision,
                exit_code=None,
                granted=granted,
            )
            self._remember_issued(references, secrets)
            stopped = 0
            outcome = None

            def stop_leftovers():
                nonlocal stopped, outcome
                outcome = root_run.stop() if root_run else stop_marked((run_id,))
                stopped += outcome.stopped
                if (
                    root_run
                    and (outcome.remaining or not outcome.checked)
                    and root_run not in self._root_left
                ):
                    self._root_left.append(root_run)

            try:
                start = self.runner
                if root_run is not None:
                    start = functools.partial(
                        root_run.run,
                        self.runner,
                        identity=executable_identity,
                        script=script_key,
                    )
                result = start(
                    argv,
                    env=command_env,
                    cwd=values["cwd"],
                    timeout=values["timeout"],
                    limit=output_limit,
                    executable=executable,
                    on_exit=stop_leftovers,
                )
            finally:
                stop_leftovers()
                self._report_leftovers(stopped, outcome)
        except Exception:
            self._audit_run(
                prompt_request,
                decision=decision,
                exit_code=None,
                granted=granted,
                timed_out=None,
                runner_error=True,
            )
            self._status("\u2717", "Command could not be started", RED)
            return _error("internal_error", "request could not be completed")
        finally:
            try:
                if os.path.lexists(temporary_directory):
                    shutil.rmtree(temporary_directory)
            except OSError:
                try:
                    self._status(
                        "\u26a0", "Temporary directory could not be removed", YELLOW
                    )
                except Exception:
                    pass

        if root_run is not None and root_run.state != "started":
            return self._root_not_started(
                prompt_request,
                decision,
                root_run.state,
                result,
                list(secrets.values()),
            )
        self._audit_run(
            prompt_request,
            decision=decision,
            exit_code=result.exit,
            granted=granted,
            timed_out=result.timed_out,
            leftovers=stopped + outcome.remaining,
            broker_stopping=self._stopping,
        )
        if result.timed_out:
            self._status(
                "\u2717",
                f"Command timed out after {values['timeout']}s and was stopped",
                RED,
            )
            return _error("timeout", "command timed out")
        if result.exit == 0:
            self._status("\u2713", "Command finished: exit code 0", GREEN)
        else:
            self._status(
                "\u2717", f"Command finished: exit code {result.exit}", YELLOW
            )

        stdout, stderr = (
            mask(
                stream,
                list(secrets.values()),
                # Masking shortens the output, so without this cut an
                # unrecognized part of a secret could move below the limit.
                cut=(
                    len(stream) - tail
                    if result.truncated and len(stream) >= output_limit
                    else None
                ),
                names=list(secrets),
            )
            for stream in (result.stdout, result.stderr)
        )
        truncated = result.truncated or (
            len(stdout) > _MAX_OUTPUT_BYTES or len(stderr) > _MAX_OUTPUT_BYTES
        )
        stdout = stdout[:_MAX_OUTPUT_BYTES]
        stderr = stderr[:_MAX_OUTPUT_BYTES]
        return {
            "ok": True,
            "decision": decision,
            "exit": result.exit,
            "stdout_b64": base64.b64encode(stdout).decode("ascii"),
            "stderr_b64": base64.b64encode(stderr).decode("ascii"),
            "truncated": truncated,
            "agent_stopping": self._stopping,
        }

    def _root_not_started(self, prompt_request, decision, state, result, secrets):
        """Answer when sudo, systemd-run or the starter ended before the command."""
        changed = state == "changed"
        known = changed or result.timed_out or self._stopping
        self._audit_run(
            prompt_request,
            decision=decision,
            exit_code=None,
            granted=False,
            timed_out=result.timed_out or None,
            executable_changed=changed,
            runner_error=not known,
            broker_stopping=self._stopping,
        )
        if changed:
            self._status("\u2717", "A file changed after it was allowed - not run", RED)
            return _error("executable_changed", "a file changed after it was allowed")
        if self._stopping:
            return _error("stopping", "KeePassBro is stopping; the command was not run")
        if result.timed_out:
            self._status("\u2717", "Timed out before the start - not run", RED)
            return _error("timeout", "command timed out")
        # The text should be from sudo or systemd-run; masked all the same.
        reason = mask(result.stderr, secrets).decode("utf-8", errors="replace")
        reason = Prompter._safe_text(" ".join(reason.split())[:200])
        if state == "cancelled":
            reason = "the start was cancelled"
        self._status(
            "\u2717", f"Could not be started as root: {reason or 'no reason given'}", RED
        )
        return _error("internal_error", "command could not be started as root")

    def _audit_run(
        self,
        prompt_request,
        decision,
        exit_code,
        granted,
        timed_out=None,
        runner_error=False,
        executable_changed=False,
        grant_revoked_or_expired=False,
        bad_pin=False,
        prompt_timeout=False,
        locked=False,
        leftovers=0,
        broker_stopping=False,
    ):
        record = dict(
            pid=prompt_request["pid"],
            parent_cmdline=prompt_request["parent_cmdline"],
            cwd=prompt_request["cwd"],
            exe=prompt_request["exe"],
            why=prompt_request["why"],
            env=prompt_request["env"],
            pass_env=list(prompt_request["pass_env"]),
            argv=prompt_request["argv"],
            decision=decision,
            exit=exit_code,
            granted=granted,
        )
        if prompt_request["root"]:
            record["root"] = True
        if prompt_request.get("answered_on"):
            record["answered_on"] = prompt_request["answered_on"]
        script = prompt_request["script"]
        if script is not None:
            record["script"] = script.path
            record["script_sha256"] = script.digest
        if timed_out is not None:
            record["timed_out"] = timed_out
        if runner_error:
            record["runner_error"] = True
        if executable_changed:
            record["executable_changed"] = True
        if grant_revoked_or_expired:
            record["grant_revoked_or_expired"] = True
        if bad_pin:
            record["bad_pin"] = True
        if prompt_timeout:
            record["prompt_timeout"] = True
        if locked:
            record["locked"] = True
        if leftovers:
            record["leftover_processes"] = leftovers
        if broker_stopping:
            record["broker_stopping"] = True
        self._write_audit(**record)


def default_socket_path(environ=None):
    environ = os.environ if environ is None else environ
    configured = environ.get("KEEPASSBRO_SOCK")
    if configured:
        return Path(configured).expanduser()
    runtime_dir = environ.get("XDG_RUNTIME_DIR")
    if not runtime_dir:
        raise RuntimeError("XDG_RUNTIME_DIR is not set")
    return Path(runtime_dir) / "keepassbro" / "agent.sock"


def default_log_path(environ=None):
    environ = os.environ if environ is None else environ
    configured = environ.get("KEEPASSBRO_LOG")
    if configured:
        return Path(configured).expanduser()
    return Path("~/.local/state/keepassbro/log.jsonl").expanduser()


def _ensure_socket_directory(path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not stat.S_ISDIR(path.parent.lstat().st_mode):
        raise RuntimeError("socket directory is not a directory")
    os.chmod(path.parent, 0o700)


def _remove_stale_socket(path):
    try:
        current = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(current.st_mode):
        raise RuntimeError("socket path exists and is not a socket")

    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.connect(os.fspath(path))
    except OSError as error:
        if error.errno == errno.ENOENT:
            return
        if error.errno != errno.ECONNREFUSED:
            raise RuntimeError("cannot connect to existing socket") from None
        try:
            latest = path.lstat()
        except FileNotFoundError:
            return
        if (latest.st_dev, latest.st_ino) != (current.st_dev, current.st_ino):
            raise RuntimeError("socket path changed during startup")
        path.unlink()
    else:
        raise RuntimeError("keepassbro agent already running")
    finally:
        probe.close()


class BrokerRequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(_REQUEST_TIMEOUT_SECONDS)
        try:
            pid, uid, _gid = _peer_credentials(self.request)
        except OSError:
            self._drain_request()
            self._send(_error("denied", "peer credentials unavailable"))
            return
        if uid != os.getuid():
            self._drain_request()
            self._send(_error("denied", "peer uid is not allowed"))
            return

        try:
            line = self.rfile.readline(_MAX_REQUEST_BYTES + 1)
        except (OSError, ValueError):
            self._drain_request()
            self._audit_rejection(pid, "bad_request")
            self._send(_error("bad_request", "invalid request"))
            return
        if (
            len(line) > _MAX_REQUEST_BYTES
            or not line.endswith(b"\n")
        ):
            self._drain_request()
            self._audit_rejection(pid, "bad_request")
            self._send(_error("bad_request", "invalid request"))
            return
        try:
            request = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._audit_rejection(pid, "bad_request")
            self._send(_error("bad_request", "invalid request"))
            return

        try:
            response = self.server.broker.handle(
                request,
                pid,
                parent_cmdline=_parent_cmdline(pid),
            )
        except Exception:
            # Avoid returning exception text that might contain request data.
            response = _error("internal_error", "request could not be completed")
        self.server.broker.delivered(self._send(response))

    def _drain_request(self):
        previous_timeout = self.connection.gettimeout()
        self.connection.settimeout(_DRAIN_TIMEOUT_SECONDS)
        remaining = _MAX_DRAIN_BYTES
        try:
            while remaining > 0:
                chunk = self.rfile.readline(min(remaining, _DRAIN_CHUNK_BYTES))
                if not chunk:
                    break
                remaining -= len(chunk)
                if chunk.endswith(b"\n"):
                    break
        except (OSError, ValueError):
            pass
        finally:
            self.connection.settimeout(previous_timeout)

    def _audit_rejection(self, pid, code):
        self.server.broker._audit_rejection(pid, code)

    def _send(self, response):
        try:
            payload = (
                json.dumps(response, ensure_ascii=False, allow_nan=False) + "\n"
            ).encode("utf-8")
            self.wfile.write(payload)
            self.wfile.flush()
        except (OSError, ValueError):
            return False
        return True


class BrokerServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    block_on_close = True
    # A full queue refuses clients at once; the default is 5.
    request_queue_size = 128

    def __init__(self, socket_path, broker):
        self.broker = broker
        self._error_lock = threading.Lock()
        super().__init__(
            os.fspath(socket_path),
            BrokerRequestHandler,
            bind_and_activate=False,
        )

    def handle_error(self, request, client_address):
        with self._error_lock:
            sys.stderr.write("keepassbro: request handler failed\n")
            sys.stderr.flush()


def create_server(socket_path, broker):
    """Create a bound broker server and secure its directory and socket."""
    path = Path(socket_path).expanduser()
    _ensure_socket_directory(path)
    _remove_stale_socket(path)

    server = BrokerServer(path, broker)
    bound_stat = None
    try:
        server.server_bind()
        bound_stat = path.lstat()
        os.chmod(path, 0o600)
        server.server_activate()
    except BaseException:
        server.server_close()
        if bound_stat is not None:
            try:
                current = path.lstat()
                if (current.st_dev, current.st_ino) == (
                    bound_stat.st_dev,
                    bound_stat.st_ino,
                ):
                    path.unlink()
            except FileNotFoundError:
                pass
        raise
    server.socket_path = path
    server._socket_identity = (bound_stat.st_dev, bound_stat.st_ino)
    return server


def serve(
    vault,
    socket_path=None,
    prompter=None,
    grants=None,
    audit=None,
    on_ready=None,
    scrub=False,
    broker=None,
):
    """Serve until interrupted, then stop running commands and clean up.

    ``on_ready(socket_path)`` is called once the socket accepts connections.
    """
    if socket_path is None:
        socket_path = default_socket_path()
    if audit is None:
        audit = audit_module.Audit(default_log_path())
    if broker is None:
        broker = Broker(
            vault, prompter=prompter, grants=grants, audit=audit, scrub=scrub
        )
    server = create_server(socket_path, broker)
    try:
        if on_ready is not None:
            on_ready(server.socket_path)
        server.serve_forever()
    finally:
        server.server_close()
        root_may_run = False
        try:
            root_may_run = broker.shutdown()
        finally:
            try:
                current = server.socket_path.lstat()
                if (current.st_dev, current.st_ino) == server._socket_identity:
                    server.socket_path.unlink()
            except FileNotFoundError:
                pass
        if root_may_run:
            # Not through the prompter: it would wait for the end of a question.
            try:
                print(
                    "\n"
                    + status_line(
                        "\u26a0",
                        "Commands run as root may still be running: "
                        "systemctl list-units 'keepassbro-*'",
                        RED,
                        use_color(sys.stderr),
                    ),
                    file=sys.stderr,
                    flush=True,
                )
            except OSError:
                pass
