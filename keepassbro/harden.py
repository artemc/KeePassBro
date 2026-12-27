"""Process protections for the long-running secret broker."""

import ctypes
import errno
import os
import resource


_PR_SET_DUMPABLE = 4
_PR_SET_PDEATHSIG = 1


def harden_process():
    """Disable ptrace access and core dumps, or raise before the broker starts.

    The hard RLIMIT_CORE limit is zero and is inherited by child commands.
    They cannot raise it without root; this prevents an agent from using
    prlimit to raise the broker's core-dump limit.

    Residual risk: a tracer attached to the parent before this protection and
    using PTRACE_O_TRACEFORK may continue tracing the broker child before its
    TracerPid check. This is closed only when kernel.yama.ptrace_scope >= 1 on
    the host.
    """
    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except Exception:
        raise RuntimeError("cannot load process control library") from None

    try:
        prctl = libc.prctl
    except AttributeError:
        raise RuntimeError("cannot disable process dumps: prctl is unavailable") from None

    prctl.argtypes = (
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    )
    prctl.restype = ctypes.c_int

    ctypes.set_errno(0)
    if prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        error_number = ctypes.get_errno() or errno.EIO
        raise RuntimeError(
            f"cannot disable process dumps: {os.strerror(error_number)}"
        )

    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError) as error:
        raise RuntimeError(f"cannot disable core dumps: {error}") from None


def check_tracer():
    """Raise if a debugger is attached to this process."""
    try:
        with open("/proc/self/status", encoding="ascii") as status_file:
            tracer_line = next(
                line for line in status_file if line.startswith("TracerPid:")
            )
        tracer_pid = int(tracer_line.split()[1])
    except (OSError, StopIteration, ValueError, IndexError):
        raise RuntimeError(
            "cannot verify process tracer; broker not started; "
            "run it outside a restricted sandbox"
        ) from None
    if tracer_pid != 0:
        raise RuntimeError("a debugger is attached to the broker - not started")


def set_parent_death_signal(signum):
    """Ask the kernel to signal this process when its parent exits."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except Exception:
        raise RuntimeError("cannot set parent-death signal") from None

    try:
        prctl = libc.prctl
    except AttributeError:
        raise RuntimeError("cannot set parent-death signal: prctl is unavailable") from None

    prctl.argtypes = (
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    )
    prctl.restype = ctypes.c_int

    ctypes.set_errno(0)
    if prctl(_PR_SET_PDEATHSIG, signum, 0, 0, 0) != 0:
        error_number = ctypes.get_errno() or errno.EIO
        raise RuntimeError(
            f"cannot set parent-death signal: {os.strerror(error_number)}"
        )
