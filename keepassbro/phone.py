"""Allow requests on the owner's phone: a push message, a page and a passkey.

The broker serves the page itself on 127.0.0.1, behind the owner's HTTPS proxy.
A push message only calls the owner; it says which project asks, never the
secret or the command. The answer comes from the page and is signed by a key
that stays in the phone and works only after its fingerprint or face check.

Needs python3-fido2, python3-http-ece and python3-py-vapid; importing this
module without them raises ImportError.
"""

import base64
import hashlib
import hmac
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time
from urllib.parse import urlsplit
import urllib.request

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import fido2.features
from fido2.server import Fido2Server
from fido2.webauthn import AttestedCredentialData, PublicKeyCredentialRpEntity
from fido2.webauthn import PublicKeyCredentialUserEntity
import http_ece
from py_vapid import Vapid02

from keepassbro import phone_page
from keepassbro.audit import _ensure_private_directory

fido2.features.webauthn_json_mapping.enabled = True

DEFAULT_PORT = 8377
_SCRYPT = {"n": 2**15, "r": 8, "p": 1, "dklen": 32, "maxmem": 64 * 1024 * 1024}
_FILE_LABEL = b"keepassbro phone 1"
_COOKIE = "keepassbro"
_COOKIE_SECONDS = 400 * 24 * 3600  # The most that Chrome keeps.
_MAX_BODY_BYTES = 20_000
_SOCKET_SECONDS = 15
_PUSH_SECONDS = 10
_MAX_PENDING = 10
_MAX_RESULTS = 50
# Browsers get push addresses only from these; nothing else is contacted.
_PUSH_HOSTS = (
    "fcm.googleapis.com",
    ".push.apple.com",
    ".push.services.mozilla.com",
    ".notify.windows.com",
)
_STATES = {"once": "allowed_once", "hour": "allowed_hour", "deny": "denied"}


class PhoneError(RuntimeError):
    """A problem to show to the owner; the text holds no secrets."""


class _Refused(Exception):
    """An answer to the page: HTTP status and a short text."""

    def __init__(self, status, text):
        super().__init__(text)
        self.status = status


def _encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def page_address(url):
    """Return ``url`` ending with a slash, or raise PhoneError.

    Browsers give passkeys and push messages only to HTTPS pages with a domain
    name; plain HTTP works for localhost alone.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        parts.port
    except ValueError:
        raise PhoneError("the phone address is not a valid URL") from None
    if parts.scheme != "https" and not (parts.scheme == "http" and host == "localhost"):
        raise PhoneError("the phone address must start with https://")
    if not host or parts.query or parts.fragment or parts.username is not None:
        raise PhoneError("the phone address must look like https://keys.example.com/")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise PhoneError("the phone address needs a domain name, not an IP address")
    return url if url.endswith("/") else url + "/"


class Store:
    """The connected phone, in a file encrypted with the master password.

    An agent can read and replace files of the same user. Encryption keeps it
    from adding a phone of its own and from sending push messages as us.
    """

    def __init__(self, path, password):
        self.path = Path(path)
        self._salt = None
        self._key = None
        try:
            self._raw = self.path.read_bytes()
        except FileNotFoundError:
            self._raw = None
        if self._raw is not None:
            try:
                self._saved = json.loads(self._raw)
                self._salt = _decode(self._saved["salt"])
            except (ValueError, KeyError, TypeError):
                self._saved = None
        if self._salt is None:
            self._salt = os.urandom(16)
        self._key = hashlib.scrypt(password.encode("utf-8"), salt=self._salt, **_SCRYPT)

    @property
    def exists(self):
        return self._raw is not None

    def load(self):
        try:
            return json.loads(
                AESGCM(self._key).decrypt(
                    _decode(self._saved["nonce"]), _decode(self._saved["data"]), _FILE_LABEL
                )
            )
        except (InvalidTag, ValueError, KeyError, TypeError):
            raise PhoneError(
                "the saved phone cannot be read (damaged, or another master password); "
                "connect it again with --phone or use --pin"
            ) from None

    def save(self, data):
        nonce = os.urandom(12)
        sealed = AESGCM(self._key).encrypt(nonce, json.dumps(data).encode(), _FILE_LABEL)
        text = json.dumps(
            {"salt": _encode(self._salt), "nonce": _encode(nonce), "data": _encode(sealed)}
        )
        _ensure_private_directory(self.path.parent)
        fd, name = tempfile.mkstemp(dir=self.path.parent, prefix=".phone-")
        try:
            with os.fdopen(fd, "w", encoding="ascii") as target:
                target.write(text + "\n")
                target.flush()
                os.fsync(target.fileno())
            os.replace(name, self.path)
        except BaseException:
            os.unlink(name)
            raise


class Question:
    """One question open on the phone and in the terminal; the first answer wins."""

    def __init__(self, view, choices, deadline):
        self.id = secrets.token_urlsafe(12)
        self.view = view
        self.choices = choices
        self.deadline = deadline
        self.on_phone = False
        self.challenge = None
        self._decision = None
        self._lock = threading.Lock()
        # Readable once the phone has answered, to wake the terminal reader.
        self.wake_fd, self._wake_write = os.pipe()

    @property
    def decision(self):
        with self._lock:
            return self._decision

    def settle(self, decision, on_phone=False):
        """Record ``decision`` if there is none yet; return the one that counts."""
        with self._lock:
            if on_phone and self._decision is None and time.monotonic() >= self.deadline:
                return "timeout"
            if self._decision is None:
                self._decision = decision
                self.on_phone = on_phone
                if on_phone:
                    os.write(self._wake_write, b"!")
            return self._decision

    def close(self):
        self.settle("timeout")
        os.close(self.wake_fd)
        os.close(self._wake_write)

    def state(self):
        decision = self.decision
        if decision is None:
            return "waiting" if time.monotonic() < self.deadline else "expired"
        return _STATES.get(decision, "expired")


def _push_host(endpoint):
    """Return the host of a push address, or raise ValueError."""
    if not isinstance(endpoint, str) or len(endpoint) > 2000:
        raise ValueError("push address")
    parts = urlsplit(endpoint)
    host = parts.hostname or ""
    if parts.scheme != "https" or parts.port not in (None, 443) or not any(
        host.endswith(known) if known.startswith(".") else host == known
        for known in _PUSH_HOSTS
    ):
        raise ValueError("push address")
    return host


def _checked_subscription(value):
    """Keep only what sending needs from a browser's push subscription."""
    try:
        _push_host(value["endpoint"])
        key, auth = value["keys"]["p256dh"], value["keys"]["auth"]
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _decode(key))
        if len(_decode(auth)) != 16:
            raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError):
        raise _Refused(400, "This browser's push address is not supported.") from None
    return {"endpoint": value["endpoint"], "p256dh": key, "auth": auth}


def _send_push(subscription, vapid_key, message, seconds):
    """Encrypt ``message`` for the phone and hand it to its push service."""
    body = http_ece.encrypt(
        json.dumps(message).encode("utf-8"),
        salt=os.urandom(16),
        private_key=ec.generate_private_key(ec.SECP256R1()),
        dh=_decode(subscription["p256dh"]),
        auth_secret=_decode(subscription["auth"]),
    )
    headers = Vapid02.from_raw(vapid_key.encode("ascii")).sign(
        {
            "aud": f"https://{_push_host(subscription['endpoint'])}",
            # Required by the protocol; says nothing about the owner.
            "sub": "mailto:keepassbro@example.com",
            "exp": int(time.time()) + 3600,
        }
    )
    headers |= {
        "TTL": str(max(int(seconds), 1)),
        "Urgency": "high",
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream",
    }
    request = urllib.request.Request(
        subscription["endpoint"], data=body, headers=headers, method="POST"
    )
    with urllib.request.urlopen(request, timeout=_PUSH_SECONDS):
        pass


def _new_vapid_key():
    number = ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value
    return _encode(number.to_bytes(32, "big"))


class Phone:
    """The page server and the one connected phone.

    ``data`` is what ``Store.load`` returned, or None to connect a phone:
    the first phone that registers a key becomes the candidate, shows a code,
    and counts only after ``accept``.
    """

    def __init__(self, store, data=None, url=None, port=None):
        self._store = store
        self._data = data
        self.url = page_address(data["url"] if data else url)
        self.port = data["port"] if data else port or DEFAULT_PORT
        parts = urlsplit(self.url)
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.base = parts.path
        self._secure = parts.scheme == "https"
        self._vapid = data["vapid"] if data else _new_vapid_key()
        self._fido = Fido2Server(
            PublicKeyCredentialRpEntity(name="KeePassBro", id=parts.hostname),
            verify_origin=lambda origin: origin == self.origin,
        )
        self._lock = threading.RLock()
        self._registrations = {}
        self._candidate = None
        self._candidate_ready = threading.Event()
        self._question = None
        self._results = {}
        self._server = None

    # The broker's side.

    def start(self):
        try:
            self._server = _Server(("127.0.0.1", self.port), _Handler)
        except OSError as error:
            raise PhoneError(
                f"the phone page cannot use port {self.port}: {error.strerror}"
            ) from None
        self._server.phone = self
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def stop(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()

    @property
    def connected(self):
        with self._lock:
            return self._data is not None

    def wait_candidate(self, timeout=None):
        """Wait for a phone that asks to connect; return its code or None."""
        if not self._candidate_ready.wait(timeout):
            return None
        with self._lock:
            return self._candidate["code"]

    def accept(self):
        """Connect the candidate instead of any phone connected before."""
        with self._lock:
            data = {
                "url": self.url,
                "port": self.port,
                "vapid": self._vapid,
                **{name: self._candidate[name] for name in ("credential", "push", "cookie")},
            }
            self._store.save(data)
            self._data = data
            self._candidate = None
            self._registrations.clear()

    def refuse(self):
        with self._lock:
            self._candidate = None
            self._registrations.clear()
            self._candidate_ready.clear()

    def ask(self, view, choices, deadline):
        """Open a question on the phone page."""
        question = Question(view, choices, deadline)
        with self._lock:
            self._question = question
        return question

    def notify(self, question, on_push_failure):
        """Send the push for an open question in the background."""
        with self._lock:
            push = self._data["push"]
        message = {"id": question.id, "text": question.view["title"]}
        seconds = question.deadline - time.monotonic()

        def send():
            try:
                _send_push(push, self._vapid, message, seconds)
            except Exception:
                on_push_failure(question)

        threading.Thread(target=send, daemon=True).start()

    def finish(self, question):
        """Take the question off the phone; its result stays known for a while."""
        question.close()
        with self._lock:
            if self._question is question:
                self._question = None
            self._results[question.id] = question.state()
            while len(self._results) > _MAX_RESULTS:
                del self._results[next(iter(self._results))]

    # The page's side. Each method returns the JSON for the page.

    def _knows(self, cookie, holder):
        digest = hashlib.sha256((cookie or "").encode("utf-8")).hexdigest()
        return holder is not None and hmac.compare_digest(digest, holder["cookie"])

    def _require_phone(self, cookie):
        if not self._knows(cookie, self._data):
            raise _Refused(403, "This phone is not connected.")

    def page_state(self, cookie):
        with self._lock:
            if self._knows(cookie, self._data):
                question = self._question
                waiting = question is not None and question.state() == "waiting"
                return {
                    "phase": "connected",
                    "push_key": self._push_key(),
                    "waiting": question.id if waiting else None,
                }
            if self._data is not None:
                return {"phase": "stranger"}
            if self._knows(cookie, self._candidate):
                return {"phase": "confirm", "code": self._candidate["code"]}
            return {"phase": "pair", "push_key": self._push_key()}

    def _push_key(self):
        public = Vapid02.from_raw(self._vapid.encode("ascii")).public_key
        return _encode(public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))

    def _require_pairing(self):
        if self._data is not None:
            raise _Refused(403, "This broker is not connecting phones now.")
        if self._candidate is not None:
            raise _Refused(409, "Another phone is connecting. Refuse it in the terminal first.")

    def pair_begin(self):
        with self._lock:
            self._require_pairing()
            options, state = self._fido.register_begin(
                PublicKeyCredentialUserEntity(
                    id=b"owner", name="KeePassBro", display_name="KeePassBro"
                ),
                # Not a synced passkey: the key stays in this phone. Chrome on
                # Android also fails to save the other kind on some phones.
                resident_key_requirement="discouraged",
                user_verification="required",
                authenticator_attachment="platform",
            )
            token = secrets.token_urlsafe(16)
            self._registrations[token] = state
            while len(self._registrations) > _MAX_PENDING:
                del self._registrations[next(iter(self._registrations))]
            return {"token": token, "options": dict(options)}

    def pair_finish(self, body):
        """Return the page's answer and the cookie that the phone keeps."""
        with self._lock:
            self._require_pairing()
            state = self._registrations.pop(body.get("token"), None)
            if state is None:
                raise _Refused(400, "Start again.")
            push = _checked_subscription(body.get("push"))
            result = self._fido.register_complete(state, body["credential"])
            credential = bytes(result.credential_data)
            cookie = secrets.token_urlsafe(32)
            number = int.from_bytes(hashlib.sha256(credential).digest()[:8], "big")
            self._candidate = {
                "credential": _encode(credential),
                "push": push,
                "cookie": hashlib.sha256(cookie.encode("ascii")).hexdigest(),
                "code": f"{number % 10_000:04}",
            }
            self._candidate_ready.set()
            return {"code": self._candidate["code"]}, cookie

    def update_push(self, cookie, body):
        """Browsers change the push address now and then."""
        with self._lock:
            self._require_phone(cookie)
            push = _checked_subscription(body.get("push"))
            if push != self._data["push"]:
                data = {**self._data, "push": push}
                self._store.save(data)
                self._data = data
            return {}

    def _open_question(self, cookie, question_id):
        """Return the open question, or None if ``question_id`` has ended."""
        self._require_phone(cookie)
        question = self._question
        if question is None or question.id != question_id or question.state() != "waiting":
            return None
        return question

    def _ended(self, question_id):
        question = self._question
        if question is not None and question.id == question_id:
            return {"state": question.state()}
        return {"state": self._results.get(question_id, "expired")}

    def request(self, cookie, question_id):
        with self._lock:
            question = self._open_question(cookie, question_id)
            if question is None:
                return self._ended(question_id)
            return {
                **question.view,
                "state": "waiting",
                "choices": question.choices,
                "left": max(question.deadline - time.monotonic(), 0),
            }

    def deny(self, cookie, body):
        with self._lock:
            question = self._open_question(cookie, body.get("id"))
            if question is not None:
                question.settle("deny", on_phone=True)
            return self._ended(body.get("id"))

    def allow_begin(self, cookie, body):
        with self._lock:
            question = self._open_question(cookie, body.get("id"))
            if question is None:
                return self._ended(body.get("id"))
            choice = body.get("choice")
            if choice not in question.choices:
                raise _Refused(400, "This choice is not available.")
            options, state = self._fido.authenticate_begin(
                [self._credential()], user_verification="required"
            )
            # The signature covers a random number that stands for this
            # question and this choice; a new one replaces it.
            question.challenge = (choice, state)
            return {"state": "waiting", "options": dict(options)}

    def allow_finish(self, cookie, body):
        with self._lock:
            question = self._open_question(cookie, body.get("id"))
            if question is None:
                return self._ended(body.get("id"))
            challenge, question.challenge = question.challenge, None
            if challenge is None:
                raise _Refused(400, "Start again.")
            choice, state = challenge
            try:
                self._fido.authenticate_complete(
                    state, [self._credential()], body["credential"]
                )
            except Exception:
                raise _Refused(403, "The phone's signature is not valid.") from None
            question.settle(choice, on_phone=True)
            return self._ended(question.id)

    def _credential(self):
        return AttestedCredentialData(_decode(self._data["credential"]))


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass  # A broken connection must not write into the owner's question.


class _Handler(BaseHTTPRequestHandler):
    timeout = _SOCKET_SECONDS
    server_version = "KeePassBro"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _path(self):
        """Path below the page address, whether or not the proxy cut its prefix."""
        path = urlsplit(self.path).path
        base = self.server.phone.base
        if base != "/" and path.startswith(base):
            path = "/" + path[len(base) :]
        return path

    def _cookie(self):
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return cookies[_COOKIE].value if _COOKIE in cookies else None

    def _reply(self, body, content_type, status=200, cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        if cookie is not None:
            phone = self.server.phone
            self.send_header(
                "Set-Cookie",
                f"{_COOKIE}={cookie}; Path={phone.base}; Max-Age={_COOKIE_SECONDS}; "
                f"HttpOnly; SameSite=Strict{'; Secure' if phone._secure else ''}",
            )
        self.end_headers()
        self.wfile.write(body)

    def _reply_json(self, value, status=200, cookie=None):
        self._reply(json.dumps(value).encode("utf-8"), "application/json", status, cookie)

    def do_GET(self):
        phone = self.server.phone
        path = self._path()
        found = phone_page.FILES.get(path)
        if found is not None:
            content_type, body = found
            self._reply(body, content_type)
            return
        self._answer(self._get, phone, path)

    def _get(self, phone, path):
        cookie = self._cookie()
        if path == "/api/state":
            state = phone.page_state(cookie)
            # Sent again each time, so that a phone in use is never forgotten.
            return state, cookie if state["phase"] == "connected" else None
        if path.startswith("/api/request/"):
            return phone.request(cookie, path.removeprefix("/api/request/")), None
        raise _Refused(404, "Not found.")

    def do_POST(self):
        self._answer(self._post, self.server.phone, self._path())

    def _post(self, phone, path):
        # Other sites in the same browser must not act for the owner.
        if self.headers.get("Origin") != phone.origin:
            raise _Refused(403, "Open the page at its own address.")
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal() or int(length) > _MAX_BODY_BYTES:
            raise _Refused(400, "Wrong request.")
        body = json.loads(self.rfile.read(int(length)))
        if not isinstance(body, dict):
            raise _Refused(400, "Wrong request.")
        if path == "/api/pair/begin":
            return phone.pair_begin(), None
        if path == "/api/pair/finish":
            return phone.pair_finish(body)
        actions = {
            "/api/push": phone.update_push,
            "/api/deny": phone.deny,
            "/api/allow/begin": phone.allow_begin,
            "/api/allow/finish": phone.allow_finish,
        }
        if path not in actions:
            raise _Refused(404, "Not found.")
        return actions[path](self._cookie(), body), None

    def _answer(self, action, phone, path):
        try:
            value, cookie = action(phone, path)
        except _Refused as refused:
            self.close_connection = True
            self._reply_json({"error": str(refused)}, refused.status)
        except OSError:
            raise
        except Exception:
            self.close_connection = True
            self._reply_json({"error": "Wrong request."}, 400)
        else:
            self._reply_json(value, cookie=cookie)
