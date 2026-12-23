"""Stop the processes that an approved command left behind.

The broker gives every command a random ``KEEPASSBRO_RUN_ID``. A child inherits
it with its environment, also after ``setsid`` or a double fork, so all
processes of one run can be found. Not found are a process that cleared its
environment, belongs to another user (``sudo``) or forbids reading its memory
(``ssh-agent``), and a chain of processes each of which forks and exits at once.
"""

import os
import signal
import time
from typing import NamedTuple

RUN_ID_NAME = "KEEPASSBRO_RUN_ID"
_TERM_SECONDS = 1
_LIMIT_SECONDS = 3
_INTERVAL_SECONDS = 0.05


class Outcome(NamedTuple):
    """Counts of processes; ``checked`` is False if /proc could not be read."""

    stopped: int
    remaining: int
    checked: bool = True


def _marked(run_ids):
    """Return ``({pid: pidfd}, complete)`` for the live processes of ``run_ids``.

    The pidfd is opened before the environment is read, so a signal sent
    through it cannot reach another process that got the same PID later.
    ``complete`` is False if the search itself failed, for example without free
    descriptors: that must not look like an empty result, and what was found
    before can still be stopped.
    """
    marks = {f"{RUN_ID_NAME}={run_id}".encode("ascii") for run_id in run_ids}
    found = {}
    try:
        for name in os.listdir("/proc"):
            if not name.isdecimal() or int(name) == os.getpid():
                continue
            pidfd = None
            try:
                pidfd = os.pidfd_open(int(name))
                with open(f"/proc/{name}/environ", "rb") as source:
                    if not marks.isdisjoint(source.read().split(b"\0")):
                        found[int(name)] = pidfd
                        pidfd = None
            except (ProcessLookupError, FileNotFoundError, PermissionError):
                pass
            finally:
                if pidfd is not None:
                    os.close(pidfd)
    except OSError:
        return found, False
    return found, True


def stop_marked(run_ids, limit=_LIMIT_SECONDS):
    """Stop all processes of the given runs; return an ``Outcome``.

    They get SIGTERM, and SIGKILL after a second. The search repeats, because
    a process may start another one meanwhile, for ``limit`` seconds at most.
    """
    run_ids = tuple(run_ids)
    if not run_ids:
        return Outcome(0, 0)
    started = time.monotonic()
    term_seconds = min(_TERM_SECONDS, limit / 2)
    asked = set()
    empty_scans = 0
    while True:
        found, checked = _marked(run_ids)
        elapsed = time.monotonic() - started
        for pid, pidfd in found.items():
            try:
                if elapsed >= term_seconds:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                elif pid not in asked:
                    signal.pidfd_send_signal(pidfd, signal.SIGTERM)
            except OSError:
                pass
            finally:
                os.close(pidfd)
            asked.add(pid)
        if checked and not found:
            # A process that forks during a scan can be missed by it.
            empty_scans += 1
            if empty_scans == 2:
                return Outcome(len(asked), 0)
            continue
        empty_scans = 0
        if elapsed >= limit:
            return Outcome(len(asked - set(found)), len(found), checked)
        time.sleep(_INTERVAL_SECONDS)
