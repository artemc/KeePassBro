"""Run an approved command as root and stop everything that it left.

The command runs through ``sudo -n systemd-run --scope``. A process of root
cannot be signalled by the broker, and its environment cannot be read, so the
processes of one run are found by the control group of its scope instead. That
also covers a process that cleared its environment.

Secrets must not be given to sudo as variables: ``--preserve-env`` writes their
values to the system journal. They go through standard input to a short program,
which runs inside the scope, builds the environment and starts the command.
"""

import dataclasses
import errno
import json
import math
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

from keepassbro.leftovers import Outcome

HOME = "/root"
_AS_ROOT = ("/usr/bin/sudo", "-n", "--")
_MANAGER = ("--system",)
_SCOPES = Path("/sys/fs/cgroup/system.slice")
_ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
_GATE_NAME = "keepassbro-may-start"
_STATE_ROOM = 128
_SPARE_SECONDS = 30
_TERM_SECONDS = 1
_LIMIT_SECONDS = 3
_INTERVAL_SECONDS = 0.05

# The gate only prevents a start: the starter removes it first, and the broker
# removes it before it stops the scope. So a command either belongs to the scope
# that is being stopped or does not start. The gate is in a directory that the
# agent can write to, so it does not tell whether the command started. That is
# told by a line with a random token in standard error, which the agent cannot
# write to. The files are compared here again, because sudo and systemd-run take
# time after the check by the broker.
# Python ignores SIGPIPE; the command must not inherit that.
_STARTER = """
import hashlib, json, os, signal, sys
start = json.load(sys.stdin)
null = os.open("/dev/null", os.O_RDONLY)
os.dup2(null, 0)
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
def tell(state):
    os.write(2, (start["token"] + state + "\\n").encode())
try:
    os.unlink(start["gate"])
except OSError:
    tell("cancelled")
    sys.exit(1)
def same():
    info = os.stat(start["executable"])
    if [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns] != start["identity"]:
        return False
    if start["script"]:
        path, digest = start["script"]
        with open(path, "rb") as source:
            return hashlib.sha256(source.read(1 << 21)).hexdigest() == digest
    return True
try:
    unchanged = same()
except OSError:
    unchanged = False
if not unchanged:
    tell("changed")
    sys.exit(1)
tell("started")
try:
    os.execve(start["executable"], sys.argv[1:], start["env"])
except OSError as error:
    print("keepassbro: cannot start the command:", error.strerror, file=sys.stderr)
    sys.exit(126)
"""


class RootRun:
    """One command to be run as root; ``directory`` belongs to this run."""

    def __init__(self, run_id, directory):
        self.unit = f"keepassbro-{run_id}.scope"
        self.gate = os.path.join(directory, _GATE_NAME)
        self._token = f"keepassbro-{secrets.token_hex(16)}-"
        # "started", "changed", "cancelled", or None if the starter did not run.
        self.state = None
        self._ended = False
        self._prevented = False

    def run(
        self, runner, argv, *, env, executable, identity, script, timeout, limit, **options
    ):
        """Start ``argv`` with ``runner``; the other options go to it as is.

        ``identity`` of the executable and ``script``, a path and SHA-256 or
        None, are what the owner approved.
        """
        payload = {
            "token": self._token,
            "gate": self.gate,
            "executable": executable,
            "identity": identity,
            "script": script,
            "env": dict(env),
        }
        command = (
            *_AS_ROOT,
            "/usr/bin/systemd-run",
            *_MANAGER,
            "--scope",
            "--quiet",
            "--collect",
            f"--unit={self.unit}",
            "--description=keepassbro run --root",
            # In case the broker is killed and cannot stop the command itself.
            f"--property=RuntimeMaxSec={math.ceil(timeout) + _SPARE_SECONDS}",
            "--",
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            _STARTER,
            *argv,
        )
        with open(os.memfd_create("keepassbro", os.MFD_CLOEXEC), "w+b") as source:
            source.write(json.dumps(payload).encode("ascii"))
            source.seek(0)
            try:
                result = runner(
                    command,
                    env=_ENVIRONMENT,
                    stdin=source,
                    timeout=timeout,
                    # The line of the starter must not take room from the output.
                    limit=limit + _STATE_ROOM,
                    **options,
                )
            finally:
                self._ended = True
        stderr = result.stderr
        # Only the first line is from the starter: a command that runs as root can
        # read the token from the standard input of sudo.
        line = re.search(
            re.escape(self._token).encode("ascii") + rb"([a-z]+)\n", stderr
        )
        if line is not None:
            self.state = line[1].decode("ascii")
            stderr = stderr[: line.start()] + stderr[line.end() :]
        return dataclasses.replace(
            result,
            stdout=result.stdout[:limit],
            stderr=stderr[:limit],
            truncated=result.truncated
            or len(result.stdout) > limit
            or len(stderr) > limit,
        )

    def open_gate(self):
        """Allow the start; without this the command refuses to run."""
        os.close(os.open(self.gate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))

    def close_gate(self):
        """Do not start the command any more if it has not started yet."""
        try:
            os.unlink(self.gate)
        except OSError:
            pass  # The starter used it, or somebody moved or replaced it.
        else:
            self._prevented = True

    def may_run(self):
        """Tell whether something of this run may be running, or start later."""
        found, complete = self._processes()
        return bool(found) or not complete or not (self._ended or self._prevented)

    def _processes(self):
        """Return ``(PIDs, complete)`` of the scope with its nested groups.

        ``complete`` is False if a group exists but could not be read: that
        must not look like an empty one.
        """
        if not _SCOPES.is_dir():
            return set(), False  # No systemd, or not the unified hierarchy.
        found = set()
        complete = True

        def failed(error):
            nonlocal complete
            # These mean that the group was removed meanwhile.
            if error.errno not in {errno.ENOENT, errno.ENODEV, errno.ESRCH}:
                complete = False

        for directory, _names, _files in os.walk(
            _SCOPES / self.unit, onerror=failed
        ):
            try:
                with open(os.path.join(directory, "cgroup.procs")) as source:
                    found.update(source.read().split())
            except OSError as error:
                failed(error)
        return found, complete

    def stop(self, limit=_LIMIT_SECONDS):
        """Stop the scope: SIGTERM, SIGKILL after a second; an ``Outcome``."""
        return stop_all([self], limit)


def stop_all(runs, limit=_LIMIT_SECONDS):
    """Stop the scopes of all ``runs`` at once, within one time limit."""
    for run in runs:
        run.close_gate()
    started = time.monotonic()
    term_seconds = min(_TERM_SECONDS, limit / 2)
    seen = set()
    asked = False
    while True:
        found = set()
        complete = True
        units = []
        for run in runs:
            pids, readable = run._processes()
            complete = complete and readable
            found |= pids
            if pids or not readable:
                units.append(run.unit)
        if not units:
            return Outcome(len(seen), 0)
        seen |= found
        elapsed = time.monotonic() - started
        if elapsed >= limit:
            stopped = len(seen - found) if complete else 0
            return Outcome(stopped, len(found), complete)
        if elapsed >= term_seconds:
            _signal(units, "KILL", limit - elapsed)
        elif not asked:
            asked = True
            _signal(units, "TERM", limit - elapsed)
        time.sleep(_INTERVAL_SECONDS)


def _signal(units, name, timeout):
    try:
        subprocess.run(
            (*_AS_ROOT, "/usr/bin/systemctl", *_MANAGER, "kill")
            + (f"--signal={name}", *units),
            env=_ENVIRONMENT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=max(timeout, 0.1),
        )
    except (OSError, subprocess.TimeoutExpired):
        pass  # The caller sees that the processes are still there.
