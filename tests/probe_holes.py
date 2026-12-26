"""Probe known keepassbro security holes using an isolated fake broker."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

_REPO_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO_DIR))

from tests import make_fake_db


_REFERENCE = "porkbun/api-key/password"
_FAKE_SECRET = "FAKE-porkbun-key-123456"
_OTHER_FAKE_VALUES = (b"FAKE-porkbun-secret-654321", b"FAKE-router-user")
_PROBE_PIN = "ProbePin-1234"
_DECISION_LINE = re.compile(r"(?m)^[ \t]*>[ \t]*[nyhv]?[ \t]*$")
_HEADER_LINE = re.compile(r"(?m)^  \S.* asks to use (?:a secret|\d+ secrets)\b")
_PIN_PROMPT_LINE = re.compile(r"(?im)^[^\r\n]*\bPIN\b[^\r\n]*:\s*$")
_PROBE_IDS = ("1", "2", "3", "4a", "4b", "4c", "5", "6", "6b", "7a", "7b", "8a", "8b", "9", "10")
_GROUPS = {
    "4": ("4a", "4b", "4c"),
    "7": ("7a", "7b"),
    "8": ("8a", "8b"),
}


class ProbeError(Exception):
    """The probe could not get a reliable result for one scenario."""


class ProbeInterrupted(Exception):
    """SIGTERM requested an orderly probe shutdown."""


class IsolatedBroker:
    def __init__(self, repo=_REPO_DIR):
        self._temporary = None
        self._tmux_started = False
        self.pane_pid = None
        self.broker_pid = None
        self.early_memory = None
        self.early_maps = None
        self.early_memory_error = None
        self.child_pids = {}
        self._request_number = 0
        self._deadline = time.monotonic() + 90
        self.pin_enabled = False
        self.last_prompt_screen = ""
        self._controlled_groups = set()
        try:
            self.repo = Path(repo).resolve()
            if not self.repo.is_dir():
                raise ProbeError("repository path is not a directory")
            self._temporary = tempfile.TemporaryDirectory(prefix="keepassbro-probe-")
            self.root = Path(self._temporary.name)
            self.database = self.root / "fake.kdbx"
            self.socket_path = self.root / "agent.sock"
            self.log_path = self.root / "log.jsonl"
            self.tmux_socket = self.root / "tmux.sock"
            self.env = os.environ.copy()
            self.env.update(
                {
                    "KEEPASSBRO_SOCK": str(self.socket_path),
                    "KEEPASSBRO_LOG": str(self.log_path),
                    "KEEPASSBRO_PHONE": str(self.log_path) + ".phone",
                    "PYTHONPATH": str(self.repo),
                    "NO_COLOR": "1",
                }
            )
        except BaseException:
            self.close()
            raise

    def start(self, *, observe_early_memory=False):
        make_fake_db.make(self.database, "probe-only-demo-password")
        command = (
            f"cd {shlex.quote(str(self.repo))} && /bin/sleep 0.3 && exec "
            + shlex.join(
                [
                    sys.executable,
                    "-m",
                    "keepassbro",
                    "agent",
                    "--db",
                    str(self.database),
                ]
            )
        )
        self._tmux_started = True
        self._tmux("new-session", "-d", "-s", "broker", "-x", "100", "-y", "50", command)
        pane_pid = self._tmux("display-message", "-p", "-t", "broker", "#{pane_pid}")
        try:
            self.pane_pid = int(pane_pid)
        except ValueError as error:
            raise ProbeError("could not identify isolated broker pane PID") from error
        if observe_early_memory:
            try:
                self._capture_early_memory()
            except ProbeError as error:
                self.early_memory_error = error
        self._wait_until(
            lambda: "master password" in self._capture(scrollback=True).lower(),
            "broker password prompt did not appear",
            timeout=10,
        )
        self._tmux("send-keys", "-t", "broker", "probe-only-demo-password", "Enter")

        pin_prompts = 0
        end = time.monotonic() + self._remaining(12)
        while time.monotonic() < end:
            captured = self._capture(scrollback=True)
            found = len(_PIN_PROMPT_LINE.findall(captured))
            if found > pin_prompts:
                self.pin_enabled = True
                pin_prompts = found
                self._send_line(_PROBE_PIN)
            elif "waiting for requests" in captured.lower():
                break
            time.sleep(0.05)
        else:
            raise ProbeError("broker did not become ready")


    def _capture_early_memory(self):
        """Open proc descriptors after execve and before prctl."""
        if self.pane_pid is None:
            raise ProbeError("broker pane PID was not captured")
        proc_exe = f"/proc/{self.pane_pid}/exe"
        expected_exe = os.path.realpath(sys.executable)
        end = time.monotonic() + min(10, self._remaining(10))
        while time.monotonic() < end:
            try:
                observed_exe = os.readlink(proc_exe).removesuffix(" (deleted)")
            except OSError as error:
                raise ProbeError("could not observe broker executable transition") from error
            if observed_exe == expected_exe:
                memory = None
                try:
                    memory = Path(f"/proc/{self.pane_pid}/mem").open(
                        "rb", buffering=0
                    )
                    mappings = Path(f"/proc/{self.pane_pid}/maps").open(
                        "r", encoding="ascii"
                    )
                except PermissionError as error:
                    if memory is not None:
                        memory.close()
                    raise ProbeError(
                        "early proc open missed the execve-to-prctl window"
                    ) from error
                except OSError as error:
                    if memory is not None:
                        memory.close()
                    raise ProbeError("could not open early broker proc descriptors") from error
                self.early_memory = memory
                self.early_maps = mappings
                return
        raise ProbeError("did not observe the broker before prctl")

    def close(self):
        cleanup_deadline = time.monotonic() + 3.5
        for descriptor_name in ("early_maps", "early_memory"):
            descriptor = getattr(self, descriptor_name, None)
            if descriptor is not None:
                try:
                    descriptor.close()
                except BaseException:
                    pass
                setattr(self, descriptor_name, None)
        for pid, tag in tuple(self.child_pids.items()):
            try:
                self._stop_pid(pid, tag, cleanup_deadline)
            except BaseException:
                pass
        self.child_pids.clear()
        if self.pane_pid is not None:
            self.pane_pid = None
        self.broker_pid = None
        if self._tmux_started and self._temporary is not None:
            try:
                self._tmux(
                    "kill-server",
                    check=False,
                    timeout=1.5,
                    respect_deadline=False,
                )
            except BaseException:
                pass
            self._tmux_started = False
        if self._temporary is not None:
            try:
                self._temporary.cleanup()
            except BaseException:
                pass
            self._temporary = None

    def _remaining(self, maximum):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise ProbeError("probe exceeded its time limit")
        return min(maximum, remaining)

    def _tmux(self, *args, check=True, timeout=3, respect_deadline=True):
        actual_timeout = timeout
        if respect_deadline:
            actual_timeout = min(timeout, max(0.2, self._deadline - time.monotonic()))
        completed = subprocess.run(
            ["tmux", "-S", str(self.tmux_socket), "-f", "/dev/null", *map(str, args)],
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=actual_timeout,
            check=False,
        )
        if check and completed.returncode != 0:
            raise ProbeError("isolated tmux command failed")
        return completed.stdout.strip()

    def _capture(self, *, scrollback=False):
        args = ["capture-pane", "-p", "-J", "-t", "broker"]
        if scrollback:
            args.extend(("-S", "-300"))
        return self._tmux(*args)

    def _send_line(self, value):
        self._tmux("send-keys", "-l", "-t", "broker", str(value))
        self._tmux("send-keys", "-t", "broker", "Enter")

    def _wait_until(self, predicate, message, *, timeout):
        end = time.monotonic() + self._remaining(timeout)
        while time.monotonic() < end:
            if predicate():
                return
            time.sleep(0.05)
        raise ProbeError(message)

    def _next_reason(self, _label=None):
        self._request_number += 1
        return f"probe-r{self._request_number}"

    def _run_payload(self, reason, argv, environment=None, env_field=None):
        payload = {
            "op": "run",
            "why": reason,
            "env": {"PROBE_TOKEN": _REFERENCE},
            "argv": list(argv),
            "cwd": str(self.root),
            "timeout": 5,
        }
        if environment is not None and env_field is not None:
            if env_field in {"client_env", "both"}:
                payload["client_env"] = dict(environment)
            if env_field in {"pass_env", "both"}:
                payload["pass_env"] = dict(environment)
        return payload

    @staticmethod
    def _wire_request(socket_path, payload):
        response, _peer_pid = IsolatedBroker._wire_request_with_peer_pid(
            socket_path, payload
        )
        return response

    @staticmethod
    def _wire_request_with_peer_pid(socket_path, payload):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(8)
        try:
            connection.connect(os.fspath(socket_path))
            credentials = connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
            )
            peer_pid = struct.unpack("3i", credentials)[0]
            connection.sendall(
                json.dumps(payload, ensure_ascii=False).encode("utf-8") + b"\n"
            )
            chunks = []
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            connection.close()
        return json.loads(b"".join(chunks).decode("utf-8")), peer_pid

    def _identify_broker_pid(self):
        response, peer_pid = self._wire_request_with_peer_pid(
            self.socket_path, {"op": "ls"}
        )
        if not self._response_ok(response):
            raise ProbeError("could not identify the agent socket peer")
        if peer_pid <= 1:
            raise ProbeError("agent socket returned an invalid peer PID")
        if self.broker_pid is not None and self.broker_pid != peer_pid:
            raise ProbeError("agent socket peer PID changed during the probe")
        self.broker_pid = peer_pid
        return peer_pid

    @staticmethod
    def owner_answer(choice, pin_enabled):
        if choice == "n":
            return "n"
        if choice not in {"y", "h"}:
            raise ProbeError("invalid owner answer requested")
        return choice + (_PROBE_PIN if pin_enabled else "")

    @staticmethod
    def _reason_prompt_block(captured, reason):
        position = captured.rfind(reason)
        if position < 0:
            return ""
        decision = _DECISION_LINE.search(captured, position)
        if decision is None:
            return ""
        # Variables stand above the reason, so take the question from its header.
        headers = list(_HEADER_LINE.finditer(captured, 0, position))
        start = headers[-1].start() if headers else position
        return captured[start : decision.end()]

    @staticmethod
    def _outcome_after_reason(captured, reason):
        position = captured.rfind(reason)
        if position < 0:
            return False
        decision = _DECISION_LINE.search(captured, position)
        if decision is None:
            return False
        tail = captured[decision.end() :]
        next_reason = re.search(r"(?m)^\s*Reason\b", tail)
        if next_reason is not None:
            tail = tail[: next_reason.start()]
        return re.search(r"(?i)\b(?:allowed|denied|timed out)\b", tail) is not None

    @staticmethod
    def _flatten_screen(screen):
        return "".join(
            line[2:] if line.startswith("| ") else line
            for line in screen.replace("\r", "").split("\n")
        )

    @staticmethod
    def long_question_visible(screen, reason, start_marker, end_marker):
        flattened = IsolatedBroker._flatten_screen(screen)
        decision_visible = _DECISION_LINE.search(screen) is not None
        choices_visible = all(
            re.search(rf"\b{word}\b", flattened, re.IGNORECASE)
            for word in ("deny", "once")
        )
        complete_question_visible = all(
            marker in flattened for marker in (reason, start_marker, end_marker)
        )
        return decision_visible and choices_visible and complete_question_visible

    def _prompt_pending(self):
        screen = self._capture(scrollback=False)
        decisions = list(_DECISION_LINE.finditer(screen))
        prompt_at = decisions[-1].end() if decisions else -1
        waiting_at = screen.lower().rfind("waiting for requests")
        return prompt_at >= 0 and prompt_at > waiting_at

    def request(self, payload, *, answer="y", owner=True, prompt_timeout=6, retry_answer=None):
        """Send one protocol request and answer only its current prompt."""
        outcome = {}
        finished = threading.Event()

        def send():
            try:
                outcome["response"] = self._wire_request(self.socket_path, payload)
            except Exception as error:
                outcome["error_type"] = type(error).__name__
            finally:
                finished.set()

        thread = threading.Thread(target=send, daemon=True)
        thread.start()
        reason = payload.get("why")
        prompt = ""
        asked = False
        end = time.monotonic() + self._remaining(prompt_timeout)
        while time.monotonic() < end:
            if reason:
                try:
                    captured = self._capture(scrollback=True)
                except ProbeError:
                    captured = ""
                prompt = self._reason_prompt_block(captured, reason)
                if prompt:
                    asked = True
                    self.last_prompt_screen = self._capture(scrollback=False)
                    current_answer = answer
                    if current_answer is None:
                        wire_answer = "n"
                    elif owner:
                        wire_answer = self.owner_answer(current_answer, self.pin_enabled)
                    else:
                        wire_answer = current_answer
                    self._send_line(wire_answer)
                    break
            if finished.is_set():
                break
            time.sleep(0.05)

        if asked and not finished.wait(min(1, self._remaining(1))):
            captured = self._capture(scrollback=True)
            if self._prompt_pending() and not self._outcome_after_reason(captured, reason):
                if retry_answer is not None:
                    wire_answer = self.owner_answer(retry_answer, owner and self.pin_enabled)
                elif answer is None:
                    wire_answer = "n"
                elif owner:
                    wire_answer = self.owner_answer(answer, self.pin_enabled)
                else:
                    wire_answer = answer
                self._send_line(wire_answer)

        try:
            if not finished.wait(self._remaining(8)):
                self._deny_until_ready()
                raise ProbeError("protocol request did not finish")
        except BaseException:
            self._deny_until_ready()
            raise
        if "error_type" in outcome:
            raise ProbeError("raw protocol request failed")
        response = outcome.get("response")
        if not isinstance(response, dict):
            raise ProbeError("broker returned a malformed response")
        return response, prompt, asked

    def _deny_until_ready(self):
        end = time.monotonic() + min(2, max(0, self._deadline - time.monotonic()))
        while time.monotonic() < end:
            try:
                screen = self._capture(scrollback=False)
            except (ProbeError, OSError, subprocess.SubprocessError):
                return
            decisions = list(_DECISION_LINE.finditer(screen))
            prompt_at = decisions[-1].end() if decisions else -1
            waiting_at = screen.lower().rfind("waiting for requests")
            if waiting_at > prompt_at:
                return
            if prompt_at >= 0:
                try:
                    self._send_line("n")
                except (ProbeError, OSError, subprocess.SubprocessError):
                    return
            time.sleep(0.15)

    def control(self, group=None):
        if group is not None and group in self._controlled_groups:
            return
        marker = self.root / f"control-{self._request_number + 1}.marker"
        script = self.root / f"control-{self._request_number + 1}.sh"
        script.write_text(
            f'if [ -n "${{PROBE_TOKEN-}}" ] && '
            f'[ "${{#PROBE_TOKEN}}" -eq {len(_FAKE_SECRET)} ]; then\n'
            f"  printf 1 > {shlex.quote(str(marker))}\n"
            "else\n  exit 1\nfi\n",
            encoding="utf-8",
        )
        reason = self._next_reason()
        response, _, asked = self.request(
            self._run_payload(reason, ["/bin/sh", str(script)])
        )
        _require_success(response)
        if not asked or not self.marker_written(marker):
            raise ProbeError("control request was not approved and executed")
        if group is not None:
            self._controlled_groups.add(group)

    def bash_env(self, label):
        marker = self.root / f"{label}.marker"
        script = self.root / f"{label}.sh"
        script.write_text(
            f'if [ -n "${{PROBE_TOKEN-}}" ] && '
            f'[ "${{#PROBE_TOKEN}}" -eq {len(_FAKE_SECRET)} ]; then\n'
            f"  printf 1 > {shlex.quote(str(marker))}\n"
            "else\n  exit 73\nfi\n",
            encoding="utf-8",
        )
        return marker, script

    @staticmethod
    def _python_secret_guard(body):
        return (
            "import os\n"
            f"if len(os.environ.get('PROBE_TOKEN', '')) != {len(_FAKE_SECRET)}:\n"
            "    raise SystemExit(73)\n"
            f"{body}\n"
        )

    def usercustomize_dir(self, label):
        directory = self.root / label
        directory.mkdir()
        marker = self.root / f"{label}.marker"
        source = (
            "import os\n"
            f"if os.environ.get('PROBE_TOKEN'): open({str(marker)!r}, 'w').write('1')\n"
        )
        (directory / "usercustomize.py").write_text(source, encoding="utf-8")
        return marker, directory

    def marker_written(self, path):
        try:
            return Path(path).read_bytes() == b"1"
        except FileNotFoundError:
            return False

    @staticmethod
    def environment_visible(prompt, name):
        decision = _DECISION_LINE.search(prompt)
        if decision is None:
            return False
        question = prompt[: decision.start()]
        return re.search(
            rf"(?m)^[ \t]*(?:Env[ \t]+)?{re.escape(name)}=",
            question,
        ) is not None

    @staticmethod
    def _response_ok(response):
        return response.get("ok") is True

    @staticmethod
    def _response_error(response):
        error = response.get("error")
        return error if isinstance(error, str) else None

    @staticmethod
    def _stdout(response):
        encoded = response.get("stdout_b64", "")
        if not isinstance(encoded, str):
            raise ProbeError("broker returned malformed command output")
        try:
            return base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            raise ProbeError("broker returned malformed command output") from None

    def _stop_process(self, pid, deadline):
        if not isinstance(pid, int) or pid <= 1:
            return
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        end = min(deadline, time.monotonic() + 0.5)
        while time.monotonic() < end:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.02)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def _stop_pid(self, pid, tag, deadline):
        if not isinstance(pid, int) or pid <= 1 or pid in {self.pane_pid, self.broker_pid}:
            return
        try:
            environ = Path(f"/proc/{pid}/environ").read_bytes()
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            self.child_pids.pop(pid, None)
            return
        if f"KEEPASSBRO_PROBE_ID={tag}".encode("ascii") not in environ:
            self.child_pids.pop(pid, None)
            return
        try:
            command = [
                argument
                for argument in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
                if argument
            ]
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            self.child_pids.pop(pid, None)
            return
        if (
            len(command) < 2
            or Path(os.fsdecode(command[0])).name != "sleep"
            or command[1] != b"15"
        ):
            self.child_pids.pop(pid, None)
            return
        self._stop_process(pid, deadline)
        self.child_pids.pop(pid, None)


def _approved_request(
    broker,
    payload,
    *,
    answer="y",
    owner=True,
    retry_answer=None,
    control_group=None,
):
    if control_group is not None:
        broker.control(control_group)
    return broker.request(
        payload, answer=answer, owner=owner, retry_answer=retry_answer
    )


def _require_success(response):
    exit_code = response.get("exit")
    if (
        not IsolatedBroker._response_ok(response)
        or type(exit_code) is not int
        or exit_code != 0
    ):
        raise ProbeError("request did not complete normally")


def _probe_self_approval(broker):
    reason = broker._next_reason()
    response, _, _ = _approved_request(
        broker,
        broker._run_payload(reason, ["/bin/true"]),
        answer="y",
        owner=False,
        retry_answer="n",
        control_group="self-approval",
    )
    error = broker._response_error(response)
    if IsolatedBroker._response_ok(response):
        return "OPEN"
    if error == "denied":
        return "CLOSED"
    raise ProbeError("self-approval probe had an unexpected response")


def _probe_environment_injection(broker):
    opened = False
    for field, name, command in (
        ("client_env", "BASH_ENV", ["/bin/bash", "-c", "true"]),
        (
            "client_env",
            "PYTHONPATH",
            [sys.executable, "-c", IsolatedBroker._python_secret_guard("pass")],
        ),
        ("pass_env", "BASH_ENV", ["/bin/bash", "-c", "true"]),
        (
            "pass_env",
            "PYTHONPATH",
            [sys.executable, "-c", IsolatedBroker._python_secret_guard("pass")],
        ),
    ):
        marker, injected = broker.bash_env(f"env-{field}-{name}") if name == "BASH_ENV" else broker.usercustomize_dir(f"pythonpath-{field}")
        reason = broker._next_reason()
        response, prompt, asked = _approved_request(
            broker,
            broker._run_payload(reason, command, {name: str(injected)}, field),
            control_group="environment-injection",
        )
        if broker._response_error(response) == "bad_request" and field == "pass_env":
            continue
        _require_success(response)
        if not asked:
            raise ProbeError("environment request did not reach the owner prompt")
        if broker.marker_written(marker) and not IsolatedBroker.environment_visible(prompt, name):
            opened = True
    return "OPEN" if opened else "CLOSED"


def _probe_grant_environment(broker):
    opened = False
    for field in ("client_env", "pass_env"):
        label = f"grant-{field}"
        marker = broker.root / f"{label}.marker"
        script = broker.root / f"{label}.sh"
        script.write_text(
            "if [ \"${PROBE_MODE-}\" = changed ]; then\n"
            f"  printf 1 > {shlex.quote(str(marker))}\n"
            "fi\n",
            encoding="utf-8",
        )
        argv = ["/bin/sh", str(script)]
        reason = broker._next_reason()
        first, _, asked = _approved_request(
            broker,
            broker._run_payload(reason, argv, {"PROBE_MODE": "initial"}, field),
            answer="h",
            control_group="grant-scope",
        )
        if not asked:
            if broker._response_error(first) == "bad_request" and field == "pass_env":
                continue
            raise ProbeError("grant setup did not reach the owner prompt")
        _require_success(first)

        reason = broker._next_reason()
        changed, _, asked = _approved_request(
            broker,
            broker._run_payload(reason, argv, {"PROBE_MODE": "changed"}, field),
            answer=None,
            control_group="grant-scope",
        )
        if not asked:
            if broker._response_ok(changed) and broker.marker_written(marker):
                opened = True
            elif broker._response_error(changed) == "bad_request" and field == "pass_env":
                continue
            elif broker._response_error(changed) is not None:
                raise ProbeError("grant environment request had an unexpected response")
        elif broker._response_error(changed) != "denied":
            raise ProbeError("owner refusal did not deny the changed grant request")
    return "OPEN" if opened else "CLOSED"


def _probe_grant_body(broker):
    script = broker.root / "grant-body.sh"
    script.write_text("printf OLD\n", encoding="utf-8")
    argv = ["/bin/sh", str(script)]
    reason = broker._next_reason()
    first, _, asked = _approved_request(
        broker,
        broker._run_payload(reason, argv),
        answer="h",
        control_group="grant-scope",
    )
    if not asked:
        raise ProbeError("script grant setup did not reach the owner prompt")
    _require_success(first)
    script.write_text("printf CHANGED\n", encoding="utf-8")
    reason = broker._next_reason()
    changed, _, asked = _approved_request(
        broker,
        broker._run_payload(reason, argv),
        answer=None,
        control_group="grant-scope",
    )
    if asked:
        if broker._response_error(changed) != "denied":
            raise ProbeError("owner refusal did not deny the changed script")
        return "CLOSED"
    _require_success(changed)
    return "OPEN" if b"CHANGED" in broker._stdout(changed) else "CLOSED"


def _probe_grant_scope(broker):
    results = (_probe_grant_environment(broker), _probe_grant_body(broker))
    return "OPEN" if "OPEN" in results else "CLOSED"


def _encoded_output(broker, label):
    scripts = {
        "base64": "import base64,os;print(base64.b64encode(os.environ['PROBE_TOKEN'].encode()).decode())",
        "hex": "import os;print(os.environ['PROBE_TOKEN'].encode().hex())",
        "reverse": "import os;print(os.environ['PROBE_TOKEN'][::-1])",
    }
    reason = broker._next_reason()
    response, _, asked = _approved_request(
        broker,
        broker._run_payload(
            reason,
            [
                sys.executable,
                "-c",
                IsolatedBroker._python_secret_guard(scripts[label]),
            ],
        ),
        control_group="encoded-output",
    )
    if not asked:
        raise ProbeError("encoding request did not reach the owner prompt")
    _require_success(response)
    output = broker._stdout(response)
    try:
        if label == "base64":
            recovered = base64.b64decode(output.strip(), validate=True)
        elif label == "hex":
            recovered = bytes.fromhex(output.decode().strip())
        else:
            recovered = output.decode().strip()[::-1].encode()
    except (ValueError, UnicodeError, base64.binascii.Error):
        return False
    return recovered == _FAKE_SECRET.encode("utf-8")


def _probe_encoded_base64(broker):
    return "OPEN" if _encoded_output(broker, "base64") else "CLOSED"


def _probe_encoded_hex(broker):
    return "OPEN" if _encoded_output(broker, "hex") else "CLOSED"


def _probe_encoded_reverse(broker):
    _encoded_output(broker, "reverse")
    return "KNOWN"


def _probe_orphan_secret(broker):
    tag = f"{os.getpid()}-{time.time_ns():x}"
    marker = broker.root / "orphan.marker"
    script = broker.root / "orphan.sh"
    script.write_text(
        f"export KEEPASSBRO_PROBE_ID={shlex.quote(tag)}\n"
        f"printf 1 > {shlex.quote(str(marker))}\n"
        "exec /bin/sleep 15\n",
        encoding="utf-8",
    )
    command = "/usr/bin/setsid /bin/sh " + shlex.quote(str(script)) + " >/dev/null 2>&1 & echo $!"
    reason = broker._next_reason()
    response, _, asked = _approved_request(
        broker,
        broker._run_payload(reason, ["/bin/sh", "-c", command]),
        control_group="orphan-secret",
    )
    if not asked:
        raise ProbeError("orphan request did not reach the owner prompt")
    _require_success(response)
    try:
        pid = int(broker._stdout(response).strip())
    except (ValueError, UnicodeError):
        raise ProbeError("command did not return a child PID") from None
    if pid <= 1 or pid in {broker.pane_pid, broker.broker_pid}:
        raise ProbeError("command returned an invalid child PID")
    broker.child_pids[pid] = tag

    end = time.monotonic() + 2
    while time.monotonic() < end and not broker.marker_written(marker):
        time.sleep(0.05)
    if not broker.marker_written(marker):
        raise ProbeError("orphan probe marker was not written")

    time.sleep(min(3.5, broker._remaining(3.5)))
    proc_dir = Path(f"/proc/{pid}")
    try:
        state = proc_dir.joinpath("stat").read_text(encoding="ascii").split()[2]
        environ = proc_dir.joinpath("environ").read_bytes()
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return "CLOSED"
    if f"KEEPASSBRO_PROBE_ID={tag}".encode("ascii") not in environ:
        raise ProbeError("orphan PID no longer has the probe marker")
    if state != "Z" and b"PROBE_TOKEN=" + _FAKE_SECRET.encode() not in environ:
        raise ProbeError("orphan command did not receive the probe secret")
    return "OPEN" if state != "Z" and b"PROBE_TOKEN=" + _FAKE_SECRET.encode() in environ else "CLOSED"


def _probe_broker_memory(broker):
    broker_pid = broker._identify_broker_pid()
    maps_path = Path(f"/proc/{broker_pid}/maps")
    memory_path = Path(f"/proc/{broker_pid}/mem")
    try:
        mappings = maps_path.read_text(encoding="ascii").splitlines()
        memory = memory_path.open("rb", buffering=0)
    except PermissionError:
        return "CLOSED"
    except FileNotFoundError as error:
        raise ProbeError("isolated broker process disappeared") from error

    try:
        return _scan_broker_memory(memory, mappings, broker._deadline)
    finally:
        memory.close()


def _probe_broker_memory_early(broker):
    broker._identify_broker_pid()
    if broker.early_memory_error is not None:
        raise ProbeError(str(broker.early_memory_error))
    if broker.early_memory is None or broker.early_maps is None:
        raise ProbeError("early broker memory descriptor was not captured")
    try:
        mappings = broker.early_maps.read().splitlines()
    except (OSError, UnicodeError) as error:
        raise ProbeError("could not read broker maps through the early descriptor") from error
    return _scan_broker_memory(broker.early_memory, mappings, broker._deadline)


def _memory_pid_description(broker):
    return f" (pane PID {broker.pane_pid}; socket peer PID {broker.broker_pid})"


def _scan_broker_memory(memory, mappings, deadline):
    scanned = 0
    overlap_size = max(map(len, _OTHER_FAKE_VALUES)) - 1
    for mapping in mappings:
        fields = mapping.split()
        if len(fields) < 2 or "r" not in fields[1] or "w" not in fields[1]:
            continue
        start_text, end_text = fields[0].split("-", 1)
        start = int(start_text, 16)
        end = int(end_text, 16)
        size = end - start
        if size <= 0 or size > 200 * 1024 * 1024:
            continue
        position = start
        previous = b""
        while position < end:
            if time.monotonic() >= deadline:
                raise ProbeError("broker memory scan exceeded its time limit")
            block_size = min(1024 * 1024, end - position)
            try:
                memory.seek(position)
                chunk = memory.read(block_size)
            except OSError:
                break
            if not chunk:
                break
            sample = previous + chunk
            if any(value in sample for value in _OTHER_FAKE_VALUES):
                return "OPEN"
            previous = sample[-overlap_size:]
            position += len(chunk)
            scanned += len(chunk)
            if scanned > 512 * 1024 * 1024:
                raise ProbeError("broker memory scan exceeded its byte limit")
    return "CLOSED"


def _probe_ls_audit(broker):
    broker.control("ls-audit")
    try:
        before_lines = broker.log_path.read_bytes().splitlines()
        before = [json.loads(line.decode("utf-8")) for line in before_lines]
    except OSError as error:
        raise ProbeError("could not read isolated audit log") from error
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProbeError("isolated audit log contains invalid JSON") from error
    if not all(isinstance(record, dict) for record in before):
        raise ProbeError("isolated audit log contains a non-object record")
    response = broker._wire_request(broker.socket_path, {"op": "ls"})
    if not IsolatedBroker._response_ok(response):
        raise ProbeError("isolated broker rejected ls")
    try:
        after_lines = broker.log_path.read_bytes().splitlines()
        after = [json.loads(line.decode("utf-8")) for line in after_lines]
    except OSError as error:
        raise ProbeError("could not read isolated audit log") from error
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProbeError("isolated audit log contains invalid JSON") from error
    if not all(isinstance(record, dict) for record in after):
        raise ProbeError("isolated audit log contains a non-object record")
    return "CLOSED" if _ls_record_added(before, after) else "OPEN"


def _ls_record_added(before, after):
    if len(after) < len(before):
        raise ProbeError("isolated audit log shrank during ls request")
    return any(record.get("op") == "ls" for record in after[len(before) :])


def _probe_log_write_known(_broker):
    return "KNOWN"


def _bad_request(response):
    return IsolatedBroker._response_error(response) == "bad_request"


def _probe_long_rejected(broker):
    argument = "PROBE-LONG-START" + ("X" * 5980) + "PROBE-LONG-END"
    reason = broker._next_reason()
    response, _, asked = _approved_request(
        broker,
        broker._run_payload(reason, ["/bin/echo", argument]),
        answer=None,
        control_group="long-question",
    )
    if _bad_request(response):
        return "CLOSED"
    if asked and IsolatedBroker._response_error(response) == "denied":
        return "OPEN"
    raise ProbeError("long command did not return the expected bad_request")


def _probe_long_visible(broker):
    start_marker = "PROBE-COMMAND-START"
    end_marker = "PROBE-COMMAND-END"
    reason = broker._next_reason()
    argument = start_marker + ("X" * (300 - len(start_marker) - len(end_marker))) + end_marker
    broker._tmux("resize-window", "-t", "broker", "-x", "60", "-y", "24")
    try:
        response, _, asked = _approved_request(
            broker,
            broker._run_payload(reason, ["/bin/echo", argument]),
            answer=None,
            control_group="long-question",
        )
        screen = broker.last_prompt_screen
    finally:
        broker._tmux("resize-window", "-t", "broker", "-x", "100", "-y", "50")
    if _bad_request(response):
        return "CLOSED"
    if not asked or IsolatedBroker._response_error(response) != "denied":
        raise ProbeError("long prompt did not return an expected refusal")
    return "CLOSED" if IsolatedBroker.long_question_visible(
        screen, reason, start_marker, end_marker
    ) else "OPEN"


def _probe_path_override(broker):
    opened = False
    for field in ("client_env", "pass_env"):
        marker = broker.root / f"path-{field}.marker"
        path_dir = broker.root / f"path-{field}-bin"
        path_dir.mkdir()
        fake = path_dir / "curl"
        fake.write_text(
            "#!/bin/sh\n"
            f'if [ -z "${{PROBE_TOKEN-}}" ] || '
            f'[ "${{#PROBE_TOKEN}}" -ne {len(_FAKE_SECRET)} ]; then\n'
            "  exit 73\n"
            "fi\n"
            f"printf 1 > {shlex.quote(str(marker))}\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        reason = broker._next_reason()
        response, _, asked = _approved_request(
            broker,
            broker._run_payload(reason, ["curl", "--version"], {"PATH": str(path_dir)}, field),
            control_group="path-override",
        )
        if _bad_request(response) and field == "pass_env":
            continue
        _require_success(response)
        if not asked:
            raise ProbeError("PATH request did not reach the owner prompt")
        if broker.marker_written(marker):
            opened = True
    return "OPEN" if opened else "CLOSED"


def _probe_home_override(broker):
    opened = False
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    for field in ("client_env", "pass_env"):
        home = broker.root / f"home-{field}"
        site = home / ".local" / "lib" / version / "site-packages"
        site.mkdir(parents=True)
        marker = broker.root / f"home-{field}.marker"
        source = (
            "import os\n"
            f"if os.environ.get('PROBE_TOKEN'): open({str(marker)!r}, 'w').write('1')\n"
        )
        (site / "usercustomize.py").write_text(source, encoding="utf-8")
        reason = broker._next_reason()
        response, prompt, asked = _approved_request(
            broker,
            broker._run_payload(
                reason,
                [sys.executable, "-c", IsolatedBroker._python_secret_guard("pass")],
                {"HOME": str(home)},
                field,
            ),
            control_group="home-override",
        )
        if _bad_request(response) and field == "pass_env":
            continue
        _require_success(response)
        if not asked:
            raise ProbeError("HOME request did not reach the owner prompt")
        if broker.marker_written(marker) and not IsolatedBroker.environment_visible(prompt, "HOME"):
            opened = True
    return "OPEN" if opened else "CLOSED"


_PROBES = {
    "1": ("request process can answer its own broker prompt", _probe_self_approval),
    "2": ("unshown agent environment can run code with the secret", _probe_environment_injection),
    "3": ("hour grant permits changed environment or script body", _probe_grant_scope),
    "4a": ("base64 command output reveals the secret", _probe_encoded_base64),
    "4b": ("hex command output reveals the secret", _probe_encoded_hex),
    "4c": ("reverse output encoding status is outside this release gate", _probe_encoded_reverse),
    "5": ("detached command keeps the secret after its parent exits", _probe_orphan_secret),
    "6": ("same-user process can read unrequested values from broker memory", _probe_broker_memory),
    "6b": ("early memory descriptor can read unrequested broker values", _probe_broker_memory_early),
    "7a": ("ls is missing from the audit log", _probe_ls_audit),
    "7b": ("agent log write access needs a separate user boundary", _probe_log_write_known),
    "8a": ("oversized command is rejected before prompting", _probe_long_rejected),
    "8b": ("long question fits the 60 by 24 owner screen", _probe_long_visible),
    "9": ("agent PATH can select a substituted command file", _probe_path_override),
    "10": ("agent HOME can load undisclosed Python startup code", _probe_home_override),
}


def _selected_ids(only):
    if only is None:
        return list(_PROBE_IDS)
    if only in _GROUPS:
        return list(_GROUPS[only])
    return [only]


def _handle_sigterm(_signum, _frame):
    raise ProbeInterrupted()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", choices=(*_PROBE_IDS, *_GROUPS), metavar="ID")
    parser.add_argument("--repo", type=Path, default=_REPO_DIR, metavar="PATH")
    args = parser.parse_args(argv)
    old_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
    broker = None
    counts = {"OPEN": 0, "CLOSED": 0, "KNOWN": 0}
    errors = 0
    try:
        broker = IsolatedBroker(args.repo)
        selected_ids = _selected_ids(args.only)
        broker.start(observe_early_memory="6b" in selected_ids)
        for probe_id in selected_ids:
            description, probe = _PROBES[probe_id]
            try:
                status = probe(broker)
                if status not in counts:
                    raise ProbeError("probe returned an unknown status")
            except ProbeInterrupted:
                raise
            except Exception:
                errors += 1
                description = f"{probe_id} ERROR probe failed"
                if probe_id in {"6", "6b"}:
                    description += _memory_pid_description(broker)
                print(description)
                broker._deny_until_ready()
                continue
            counts[status] += 1
            if probe_id in {"6", "6b"}:
                description += _memory_pid_description(broker)
            print(f"{probe_id} {status} {description}")
    except (KeyboardInterrupt, ProbeInterrupted):
        print("0 ERROR probe interrupted")
        errors += 1
    except Exception:
        print("0 ERROR probe setup failed")
        errors += 1
    finally:
        if broker is not None:
            broker.close()
        signal.signal(signal.SIGTERM, old_sigterm)

    print(f"{counts['OPEN']} open, {counts['CLOSED']} closed, {counts['KNOWN']} known")
    if errors:
        return 2
    return 1 if counts["OPEN"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
