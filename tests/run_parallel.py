"""Run each unittest module in its own process and report complete output."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time


_TEST_COUNT = re.compile(r"^Ran\s+(\d+)\s+tests?\s+in\s+", re.MULTILINE)
_TEST_DIR = Path(__file__).resolve().parent
_REPO_DIR = _TEST_DIR.parent
_MODULE_TIMEOUT = 300
_ACTIVE_PROCESSES = set()
_ACTIVE_PROCESSES_LOCK = threading.Lock()
_STOPPING = threading.Event()


class _TerminationRequested(Exception):
    """SIGTERM requested an orderly launcher shutdown."""


@dataclass(frozen=True)
class ModuleResult:
    module: str
    returncode: int
    tests: int
    output: str
    timed_out: bool = False


def _test_count(output):
    """Return unittest's reported test count, or zero when it is absent."""
    matches = _TEST_COUNT.findall(output)
    return int(matches[-1]) if matches else 0


def _discover_modules(test_dir=_TEST_DIR):
    """Find unittest modules without including helpers or this launcher."""
    return [
        "tests." + path.stem
        for path in sorted(Path(test_dir).glob("test_*.py"))
    ]


def _run_module(module, *, cwd=_REPO_DIR, python=sys.executable):
    command = [python, "-m", "unittest", module, "-v"]
    try:
        with _ACTIVE_PROCESSES_LOCK:
            if _STOPPING.is_set():
                return ModuleResult(module, 130, 0, "module launch cancelled\n")
            process = subprocess.Popen(
                command,
                cwd=cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                start_new_session=True,
            )
            _ACTIVE_PROCESSES.add(process)
    except OSError as error:
        return ModuleResult(
            module,
            127,
            0,
            f"could not start unittest module: {error}\n",
        )

    try:
        output, _ = process.communicate(timeout=_MODULE_TIMEOUT)
    except subprocess.TimeoutExpired as error:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            process.kill()
        output, _ = process.communicate()
        if output is None:
            output = error.output or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        if output and not output.endswith("\n"):
            output += "\n"
        output += f"module timed out after {_MODULE_TIMEOUT} seconds\n"
        with _ACTIVE_PROCESSES_LOCK:
            _ACTIVE_PROCESSES.discard(process)
        return ModuleResult(
            module,
            124,
            _test_count(output),
            output,
            timed_out=True,
        )
    with _ACTIVE_PROCESSES_LOCK:
        _ACTIVE_PROCESSES.discard(process)
    return ModuleResult(module, process.returncode, _test_count(output), output)


def _stop_active_processes():
    _STOPPING.set()
    with _ACTIVE_PROCESSES_LOCK:
        processes = tuple(_ACTIVE_PROCESSES)
    if not processes:
        return
    for process in processes:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            if process.poll() is None:
                process.terminate()
    time.sleep(1)
    for process in processes:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            if process.poll() is None:
                process.kill()


def _run_modules(modules, *, cwd=_REPO_DIR, python=sys.executable):
    """Run modules concurrently and return results in discovery order."""
    if not modules:
        return []
    _STOPPING.clear()
    executor = ThreadPoolExecutor(max_workers=min(len(modules), os.cpu_count() or 1))
    try:
        futures = [
            executor.submit(_run_module, module, cwd=cwd, python=python)
            for module in modules
        ]
        results = [future.result() for future in futures]
    except BaseException:
        previous_handlers = None
        if threading.current_thread() is threading.main_thread():
            previous_handlers = (
                signal.signal(signal.SIGINT, signal.SIG_IGN),
                signal.signal(signal.SIGTERM, signal.SIG_IGN),
            )
        try:
            _stop_active_processes()
            executor.shutdown(wait=True, cancel_futures=True)
        finally:
            with _ACTIVE_PROCESSES_LOCK:
                _ACTIVE_PROCESSES.clear()
                _STOPPING.clear()
            if previous_handlers is not None:
                signal.signal(signal.SIGINT, previous_handlers[0])
                signal.signal(signal.SIGTERM, previous_handlers[1])
        raise
    executor.shutdown(wait=True)
    return results


def _handle_sigterm(_signum, _frame):
    raise _TerminationRequested()


def main():
    old_sigint = signal.signal(signal.SIGINT, signal.default_int_handler)
    old_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        modules = _discover_modules()
        if not modules:
            print("No unittest modules found.")
            return 1
        results = _run_modules(modules)
        total = sum(result.tests for result in results)
        failed = False
        for result in results:
            print(f"=== {result.module} ===")
            if result.output:
                print(result.output, end="" if result.output.endswith("\n") else "\n")
            module_failed = result.returncode != 0 or result.tests == 0
            failed = failed or module_failed
            status = "FAIL" if module_failed else "OK"
            timeout_note = f", timeout after {_MODULE_TIMEOUT}s" if result.timed_out else ""
            print(
                f"--- {result.module}: {status} "
                f"({result.tests} tests, exit {result.returncode}{timeout_note})"
            )

        print(f"Total: {total} tests, {'FAIL' if failed else 'OK'}")
        return 1 if failed else 0
    except KeyboardInterrupt:
        return 130
    except _TerminationRequested:
        return 143
    finally:
        signal.signal(signal.SIGINT, old_sigint)
        signal.signal(signal.SIGTERM, old_sigterm)


if __name__ == "__main__":
    raise SystemExit(main())
