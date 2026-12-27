"""The broker as a service: started with the computer, unlocked once by hand.

It starts locked, without a database, only to tell the owner's devices that an
agent waits. ``keepassbro unlock`` sends the master password over the socket.
There is no terminal: questions are answered on the devices.

A small parent process never sees a password. ``keepassbro lock`` ends the
child that holds the database, and the parent starts a new, locked one, so
nothing of the database stays in memory.
"""

import hmac
import json
import os
from pathlib import Path
import select
import signal
import sys
import threading
import time

from pykeepass.exceptions import CredentialsError

# All modules are loaded at the start: an update replaces the file they are in.
from keepassbro import __version__, origin, phone as phone_module, term
from keepassbro.audit import Audit, default_phone_path
from keepassbro.broker import Broker, _error, _run_request_limit_error, _valid_string
from keepassbro.broker import _validate_run_request, default_log_path, serve
from keepassbro.harden import check_tracer, harden_process, set_parent_death_signal
from keepassbro.phone import MAX_DEVICES, Phone, PhoneError, Store
from keepassbro.prompt import Prompter
from keepassbro.vault import open_vault

LOCKED_SECONDS = 120
NOTICE_SECONDS = 600
PAIRING_SECONDS = 180
_CANDIDATE_SECONDS = 1
_WRONG_PASSWORD_SECONDS = 1
_BOOT_SECONDS = 600
_FORCED_EXIT_SECONDS = 5
_RELOCK_EXIT = 86

RESTARTED = "The computer restarted."
STARTED = (
    "KeePassBro restarted, but the computer did not. "
    "If this was not you, do not type the password."
)
LOCKED = "You locked it."
NEW = "No database has been opened yet."


class _Stop(BaseException):
    def __init__(self, exit_code):
        super().__init__(exit_code)
        self.exit_code = exit_code


class PhonePrompter(Prompter):
    """Ask on the owner's devices only; what happens goes to the log."""

    def __init__(self, timeout=LOCKED_SECONDS):
        super().__init__(input=None, output=sys.stderr, timeout=timeout)

    def ask(self, request):
        with self._lock:
            asked = dict(request)
            script = asked.get("script")
            if script is not None:
                approved = self._approved_scripts.get(script.path, script.digest)
                asked["script_changed"] = approved != script.digest
            question = self.phone.ask(
                self._phone_view(asked),
                ["once", "grant"] if self._grant_offered(asked) else ["once"],
                time.monotonic() + self.timeout,
            )
            try:
                self.phone.notify(question, self._phone_failed)
                select.select([question.wake_fd], [], [], self.timeout)
                outcome = question.settle("timeout")
                if script is not None and outcome in ("once", "grant"):
                    self._approved_scripts[script.path] = script.digest
                if question.device:
                    request["answered_on"] = question.device
                return outcome
            finally:
                self.phone.finish(question)

    def _phone_failed(self, question, name):
        print(f"keepassbro: {name} not notified", file=sys.stderr, flush=True)

    def status(self, *args, **options):
        pass

    notify_granted = rejected = idle = status


def _write_private(path, value):
    phone_module.write_private(path, json.dumps(value) + "\n")


def _read_json(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _signature(path):
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


class DaemonBroker(Broker):
    """A broker that starts without a database and obeys the owner's commands.

    Any process of the same user can send these commands. What could help an
    agent (opening the database, changing the devices) needs the master password.
    """

    def __init__(self, reason, phone_path=None, **options):
        options.setdefault("prompter", PhonePrompter())
        super().__init__(None, **options)
        self.reason = reason
        self._phone_path = Path(phone_path or default_phone_path())
        # Readable without the password: which database, and whom to notify.
        self._state_path = self._phone_path.with_name("daemon.json")
        self._push_path = self._phone_path.with_name("push.json")
        if reason == STARTED and not (
            self._state_path.exists() or self._push_path.exists()
        ):
            self.reason = NEW
        self._unlocked = threading.Event()
        self._vault_lock = threading.Lock()
        self._password_lock = threading.Lock()
        self._password = None
        self._database = None
        self._database_signature = None
        self._noticed_at = None
        self._problem = None
        self._page = None
        self._pairing_timer = None
        self._operations = {
            "status": self._status_reply,
            "unlock": self._unlock,
            "lock": self._lock,
            "device_begin": self._device_begin,
            "device_candidate": self._device_candidate,
            "device_accept": self._device_accept,
            "device_cancel": self._device_cancel,
            "device_disconnect": self._device_disconnect,
        }

    @property
    def phone(self):
        return self.prompter.phone

    def start_page(self):
        """Serve the page while locked, so that it says what to do."""
        push = _read_json(self._push_path)
        try:
            page = phone_module.LockedPage(push["url"], push["port"])
            page.start()
        except (KeyError, TypeError, ValueError, OverflowError, PhoneError) as error:
            if push:
                print(f"keepassbro: no page: {error}", file=sys.stderr, flush=True)
            return
        self._page = page

    def stop_page(self):
        for page in (self._page, self.phone):
            if page is not None:
                page.stop()
        self._page = None

    # Requests of agents.

    def handle(self, request, pid, parent_cmdline=None):
        operation = request.get("op") if isinstance(request, dict) else None
        if isinstance(operation, str):
            if operation in self._operations:
                return self._operations[operation](request)
            if operation in ("run", "ls"):
                refusal = self._not_ready(request, pid)
                if refusal is not None:
                    return refusal
                self._reload()
        return super().handle(request, pid, parent_cmdline)

    def _not_ready(self, request, pid):
        """Wait for the owner to unlock; return an error, or None to go on."""
        asks = request["op"] == "run"
        if asks:
            values = _validate_run_request(request)
            if values is None or _run_request_limit_error(values) is not None:
                return None  # Refused before the database is needed.
        if not self._unlocked.is_set():
            why = values["why"] if asks else "list the names of the secrets"
            place = origin.place((asks and values["cwd"]) or f"/proc/{pid}/cwd")
            if not self._waiting.acquire(blocking=False):
                return _error("busy", "too many requests are waiting; try again later")
            try:
                self._notify_locked(origin.agent_name(pid), place, why)
                unlocked = self._unlocked.wait(LOCKED_SECONDS)
            finally:
                self._waiting.release()
            if not unlocked:
                self._write_audit(op=request["op"], pid=pid, error="locked")
                return _error(
                    "locked",
                    "the database is locked, the owner has to run: keepassbro unlock; "
                    "try again later",
                )
        if asks and (self.phone is None or not self.phone.connected):
            self._write_audit(op="run", pid=pid, error="no_device")
            return _error(
                "no_device",
                "no phone or Mac is connected, the owner has to run: keepassbro devices",
            )
        return None

    def _notify_locked(self, agent, place, why):
        with self._password_lock:
            now = time.monotonic()
            if self._noticed_at is not None and now - self._noticed_at < NOTICE_SECONDS:
                return
            self._noticed_at = now
        push = _read_json(self._push_path)
        text = f"{Prompter.phone_title(agent, place, why)}\n{self.reason} {self._advice()}"
        message = {"locked": True, "text": text}

        def send(device):
            try:
                phone_module.send_push(device["push"], push["vapid"], message, NOTICE_SECONDS)
            except Exception:
                print("keepassbro: a device was not notified", file=sys.stderr, flush=True)

        devices = push.get("devices")
        for device in devices[:MAX_DEVICES] if isinstance(devices, list) else ():
            threading.Thread(target=send, args=(device,), daemon=True).start()

    def _advice(self):
        condition = "If it was you, run" if self.reason == STARTED else "Run"
        return f"{condition}: keepassbro unlock"

    def _reload(self):
        """Read the database again if the file has changed.

        Only a file with the same master password is taken, so an agent cannot
        put its own in place; it can bring back an older copy.
        """
        with self._vault_lock:
            signature = _signature(self._database)
            if signature is None or signature == self._database_signature:
                return
            self._database_signature = signature
            try:
                self.vault = open_vault(Path(self._database).read_bytes(), self._password)
                self._problem = None
            except Exception:
                self._problem = (
                    "the database file has changed and does not open with the same "
                    "password, the former content is used; lock and unlock to read it"
                )
                self._write_audit(event="database_not_reloaded")

    # Commands of the owner.

    def _status_reply(self, _request=None):
        locked = not self._unlocked.is_set()
        phone = self.phone
        if phone is not None:
            devices = [
                {"id": device_id, "name": name, "since": since}
                for device_id, name, since in phone.devices()
            ]
        else:
            saved = _read_json(self._push_path).get("devices") if locked else None
            devices = [
                {"id": None, "name": str(device.get("name")), "since": ""}
                for device in (saved if isinstance(saved, list) else ())
                if isinstance(device, dict)
            ]
        return {
            "ok": True,
            "daemon": True,
            "version": __version__,
            "locked": locked,
            "reason": f"{self.reason} {self._advice()}" if locked else None,
            "suspicious": locked and self.reason == STARTED,
            "database": self._database or _read_json(self._state_path).get("database"),
            "entries": None if locked else len(self.vault.list()),
            "devices": devices,
            "url": None if phone is None else phone.url,
            "grants": len(self.grants.active()),
            "problem": self._problem,
        }

    def _unlock(self, request):
        path, password = request.get("path"), request.get("password")
        if not _valid_string(path) or not os.path.isabs(path) or not _valid_string(password):
            return _error("bad_request", "invalid request")
        with self._password_lock, self._vault_lock:
            if self._unlocked.is_set():
                return self._status_reply()
            signature = _signature(path)
            try:
                if not os.path.isfile(path):
                    raise OSError
                data = Path(path).read_bytes()
            except OSError:
                return _error("no_database", "database not found or not readable")
            try:
                vault = open_vault(data, password)
            except CredentialsError:
                self._write_audit(event="unlock_failed")
                return _error("wrong_password", "wrong master password")
            except Exception:
                return _error("no_database", "this is not a KeePass database")
            self._database, self._database_signature = path, signature
            self._password = password
            self.vault = vault
            self._open_phone()
            try:
                _write_private(self._state_path, {"database": path})
            except OSError:
                pass  # Then the path has to be given next time.
            self._write_audit(event="unlock", database=path)
            self._unlocked.set()
        return self._status_reply()

    def _open_phone(self):
        if self._page is not None:
            self._page.stop()
            self._page = None
        store = Store(self._phone_path, self._password)
        if not store.exists:
            return
        try:
            phone = Phone(store, store.load())
        except PhoneError:
            self._problem = "the saved devices cannot be read, connect them again"
            return
        try:
            self._use_phone(phone)
        except PhoneError as error:
            self._problem = str(error)

    def _use_phone(self, phone):
        phone.on_change = self._save_push
        phone.connect_command = "keepassbro devices"
        phone.start()
        self.prompter.phone = phone
        if phone.connected:
            self._save_push(phone)

    def _save_push(self, phone):
        """Keep what a notification needs where it can be read while locked.

        With it another process of this user can send notifications as us, but
        not answer or see a request: keys and cookies stay encrypted.
        """
        try:
            _write_private(self._push_path, phone.push_data())
        except OSError:
            print("keepassbro: cannot save where to notify", file=sys.stderr, flush=True)

    def _lock(self, _request):
        if self._unlocked.is_set():
            self._write_audit(event="lock")
            self._local.relock = True
        return {"ok": True}

    def delivered(self, sent):
        super().delivered(sent)
        if getattr(self._local, "relock", False):
            os.kill(os.getpid(), signal.SIGUSR1)

    def _refuse_owner(self, request):
        """Return an error unless ``request`` has the right master password."""
        if not self._unlocked.is_set():
            return _error("locked", "the database is locked, run: keepassbro unlock")
        password = request.get("password")
        if not _valid_string(password):
            return _error("bad_request", "invalid request")
        with self._password_lock:
            if hmac.compare_digest(password.encode(), self._password.encode()):
                return None
            # One guess at a time: this must not be faster than the file itself.
            time.sleep(_WRONG_PASSWORD_SECONDS)
        self._write_audit(event="unlock_failed")
        return _error("wrong_password", "wrong master password")

    def _device_begin(self, request):
        refusal = self._refuse_owner(request)
        if refusal is not None:
            return refusal
        phone = self.phone
        if phone is None or not phone.connected:
            url, port = request.get("url"), request.get("port")
            if not _valid_string(url) or type(port) is not int or not 0 < port < 65536:
                return _error("bad_request", "the port must be between 1 and 65535")
            try:
                new = Phone(Store(self._phone_path, self._password), url=url, port=port)
                if phone is not None:
                    phone.stop()
                    self.prompter.phone = None
                self._use_phone(new)
            except PhoneError as error:
                return _error("bad_request", str(error))
            phone = new
        elif len(phone.devices()) >= MAX_DEVICES:
            return _error("bad_request", f"{MAX_DEVICES} devices are connected, disconnect one")
        self._end_pairing()
        phone.begin_pairing()
        self._pairing_timer = threading.Timer(PAIRING_SECONDS, phone.end_pairing)
        self._pairing_timer.daemon = True
        self._pairing_timer.start()
        return {"ok": True, "url": phone.url, "seconds": PAIRING_SECONDS}

    def _end_pairing(self):
        if self._pairing_timer is not None:
            self._pairing_timer.cancel()
            self._pairing_timer = None
            self.phone.end_pairing()

    def _device_candidate(self, _request):
        found = self.phone and self.phone.wait_candidate(_CANDIDATE_SECONDS)
        if not found:
            return {"ok": True, "code": None}
        return {"ok": True, **dict(zip(("code", "article", "noun"), found))}

    def _device_accept(self, request):
        refusal = self._refuse_owner(request)
        if refusal is not None:
            return refusal
        name = self.phone and self.phone.accept_code(request.get("code"))
        if not name:
            return _error("bad_request", "this device is not connecting any more")
        self._end_pairing()
        self._problem = None
        self._write_audit(event="device_connected", device=name)
        return {"ok": True, "name": name}

    def _device_cancel(self, _request):
        self._end_pairing()
        return {"ok": True}

    def _device_disconnect(self, request):
        refusal = self._refuse_owner(request)
        if refusal is not None:
            return refusal
        names = {} if self.phone is None else {d[0]: d[1] for d in self.phone.devices()}
        name = names.get(request.get("id"))
        if name is None:
            return _error("bad_request", "no such device")
        try:
            self.phone.disconnect(request["id"])
        except PhoneError as error:
            return _error("bad_request", str(error))
        self._write_audit(event="device_disconnected", device=name)
        return {"ok": True, "name": name}


def _start_reason():
    """Tell a restart of the computer from one of the service alone."""
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return STARTED
    return RESTARTED if uptime < _BOOT_SECONDS else STARTED


def _child(reason):
    check_tracer()
    stopping_since = None

    def stop(signum, _frame):
        nonlocal stopping_since
        now = time.monotonic()
        if stopping_since is not None:
            if now - stopping_since >= _FORCED_EXIT_SECONDS:
                os._exit(128 + signum)
            return
        stopping_since = now
        raise _Stop(_RELOCK_EXIT if signum == signal.SIGUSR1 else 0)

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGUSR1):
        signal.signal(signum, stop)
    broker = DaemonBroker(reason, audit=Audit(default_log_path()))

    def ready(_path):
        broker.start_page()
        print("keepassbro: ready, locked", file=sys.stderr, flush=True)

    try:
        serve(None, broker=broker, on_ready=ready)
    finally:
        broker.stop_page()


def run():
    """Keep one child with the broker; return the exit code of the service."""
    harden_process()
    parent = os.getpid()
    child = None
    stopping = False

    def forward(signum, _frame):
        nonlocal stopping
        stopping = True
        if child:
            try:
                os.kill(child, signal.SIGTERM)
            except ProcessLookupError:
                pass

    reason = _start_reason()
    signals = {signal.SIGTERM, signal.SIGINT, signal.SIGHUP}
    for signum in signals:
        signal.signal(signum, forward)
    while True:
        # Blocked over the fork: a signal must reach either side, not get lost.
        signal.pthread_sigmask(signal.SIG_BLOCK, signals)
        child = os.fork()
        if child == 0:
            exit_code = 2
            try:
                for signum in signals:
                    signal.signal(signum, signal.SIG_DFL)
                signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)
                set_parent_death_signal(signal.SIGTERM)
                if os.getppid() == parent:
                    _child(reason)
            except _Stop as stop:
                exit_code = stop.exit_code
            except BaseException as error:
                print(f"keepassbro daemon: {error}", file=sys.stderr)
            finally:
                try:
                    sys.stderr.flush()
                finally:
                    os._exit(exit_code)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)
        _, status = os.waitpid(child, 0)
        child = None
        code = os.waitstatus_to_exitcode(status)
        if stopping:
            return 0
        if code != _RELOCK_EXIT:
            return code if code > 0 else 128 - code
        reason = LOCKED
