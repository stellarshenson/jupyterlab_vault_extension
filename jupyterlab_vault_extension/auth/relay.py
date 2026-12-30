"""The shared generic SAML/OAuth relay engine and its answer validation rules.

One engine owns sign-in addresses, waiting, bookmarklet delivery and answer validation for
both views: the generic SAML bridge (kind saml) and the generic OAuth bridge (kind oauth,
modes run-tool, run-any and oauth). The answer stays in memory only: no file, log, error,
state dict or argv holds it.
"""
import base64
import contextlib
import http.client
import re
import secrets
import threading
import time
import xml.etree.ElementTree as ET
from urllib.parse import parse_qs, urljoin, urlsplit

from defusedxml import ElementTree as DefusedET

WAIT = 600  # seconds that saml and oauth wait for the answer
LOCAL = ("localhost", "127.0.0.1", "::1")
VIEWS = ("saml", "oauth")
OAUTH_MODES = ("run-tool", "run-any", "oauth")
OTHER = "This answer belongs to another sign-in. Sign in again from this page."
UNREADABLE = "This address is not complete, or its server name is wrong."
TOKEN_REFUSAL = "This page belongs to an earlier command. Open the page of this one."
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{32,128}")
_TOKEN_INVALID = "token must be 32 to 128 characters from A-Za-z0-9_-"
_TOKEN_CANCELLED = "This token belongs to a stopped sign-in."
# shortcut: cancelled tokens expire after 300 s, table capped at 1024, upgrade if a delayed start can arrive later
CANCEL_WAIT = 300
_CANCELLED_MAX = 1024
_ANSWER_REFUSAL = {
    "waiting": "There is no sign-in address yet.",
    "terminal": "This sign-in takes its code in the terminal.",
    "delivered": "The answer was already delivered.",
}
_RUN_MODES = ("run-tool", "run-any")


# ---- sign-in validation and delivery: no server, no terminal ----

def _address(text):
    """Return a pasted address without the line breaks a terminal adds, and its parts."""
    text = "".join(text.split())
    try:
        parts = urlsplit(text)
        parts.port  # raises for a port that is no number
    except ValueError:
        parts = None
    if not parts or not re.fullmatch(r"[\w.:-]+", parts.hostname or "") or re.search(r"[^\x21-\x7e]", text):
        raise ValueError("This is not a complete address.")
    return text, parts


def _place(parts):
    """What an answer shares with the redirect_uri: scheme, host, port and path; every localhost name is equal."""
    host = "localhost" if parts.hostname in LOCAL else parts.hostname
    return parts.scheme, host, parts.port or {"http": 80, "https": 443}.get(parts.scheme), parts.path or "/"


def sign_in_address(text):
    text, parts = _address(text)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOCAL):
        raise ValueError("The sign-in address must start with https://.")
    return text


def redirect_of(address):
    """Return the redirect_uri of a sign-in address, or an empty string."""
    return parse_qs(urlsplit(address).query).get("redirect_uri", [""])[0]


def returns_to_lab(address):
    try:
        parts = _address(redirect_of(address))[1]
    except ValueError:
        return False
    return parts.scheme == "http" and parts.hostname in LOCAL


def check_answer(address, text):
    """Return the answer when it belongs to the sign-in address; a ValueError says why it does not."""
    text, got = _address(text)
    if _place(got) != _place(_address(redirect_of(address))[1]):
        raise ValueError(f"This is not the answer of this sign-in: it must start with {redirect_of(address).partition('?')[0]}")
    if parse_qs(got.query).get("state") != parse_qs(urlsplit(address).query).get("state"):
        raise ValueError(OTHER)
    return text


def provider_error(answer):
    query = parse_qs(urlsplit(answer).query)
    return " - ".join(query[k][0] for k in ("error", "error_description") if k in query) if "error" in query else ""


def saml_response(text):
    """Return (SAMLResponse, RelayState) from the raw base64 text or from a form body that holds it."""
    relay_state = ""
    if "SAMLResponse=" in text:
        form = parse_qs(text.strip())
        text = form.get("SAMLResponse", [""])[0].replace(" ", "+")  # a body copied without encoding
        relay_state = form.get("RelayState", [""])[0]
    text = "".join(text.split())
    try:
        root = DefusedET.fromstring(base64.b64decode(text, validate=True), forbid_dtd=True)
    except (ValueError, ET.ParseError):
        root = None
    if root is None or root.tag.rpartition("}")[2] != "Response":
        raise ValueError("This is not a SAML response.")
    return text, relay_state


def deliver(address, answer):
    """Request the answer from the tool that waits in the lab, then the tool's own redirects on the same port.

    Returns the HTTP status of the first reply, None when the tool closed the connection without one."""
    redirect = urlsplit(redirect_of(address))
    url, status = redirect._replace(query=urlsplit(answer).query, fragment="").geturl(), None
    for hop in range(5):
        parts = urlsplit(url)
        tool = http.client.HTTPConnection(parts.hostname, parts.port, timeout=60)
        try:
            tool.request("GET", (parts.path or "/") + ("?" + parts.query if parts.query else ""))
            reply = tool.getresponse()
            reply.read()
        except (OSError, http.client.HTTPException) as e:
            if hop == 0 and isinstance(e, ConnectionRefusedError):
                raise ValueError("The command no longer waits for this sign-in. Start it again.") from None
            break
        finally:
            tool.close()
        status = status or reply.status
        try:
            url, after = _address(urljoin(url, reply.getheader("Location", "")))
        except ValueError:
            break
        if not 300 <= reply.status < 400 or _place(after)[:3] != _place(redirect)[:3]:
            break
    return status


# ---- status texts of the views ----

def _host_of(address):
    parts = urlsplit(address)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    return host


def status_text(state, ended=False, refusal=""):
    """The status line for a session state, with the exact texts of the old relay page."""
    result = state.get("result") or ""
    delivered = state.get("status") == "delivered" and not result and (ended or not refusal)
    if delivered:
        took = ", and the program took it" if state.get("mode") in _RUN_MODES else ""
        return f"Answer delivered{took}. Continue in the terminal." + (" The command has ended." if ended else "")
    if ended:
        return (f"{result} The command has ended. The terminal shows the result. "
                "If the sign-in failed, start the command again.").strip()
    if refusal or result:
        return refusal or result
    address = state.get("address") or ""
    if not address:
        return "Waiting for a sign-in address."
    try:
        _address(address)
    except ValueError:
        return UNREADABLE
    host = _host_of(address)
    if state.get("status") == "terminal":
        return (f"This sign-in does not return to the lab. Sign in at {host}, "
                "copy the code it shows and paste it in the terminal.")
    return f"Ready. Sign in at {host}, then send the answer as described below. Keep this page open."


# ---- session and engine ----

class RelayRefused(ValueError):
    """The request carries a relay token that does not belong to the active session."""


def _check_relay_token(token):
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise ValueError(_TOKEN_INVALID)


class RelaySession:
    """One sign-in in a view: address, status, one in-memory answer and the waiting CLI event."""

    def __init__(self, kind, mode, name, address="", token=None):
        self.kind = kind  # the view: saml or oauth
        self.mode = mode  # saml, run-tool, run-any or oauth
        self.name = name
        self.address = address
        self.result = ""  # provider error or delivery note shown with the status
        self.resets = 0
        self.opened = None  # the address of the last Sign in click
        self.answer = None
        self.answered = threading.Event()
        self.lock = threading.Lock()
        self.token = token if token is not None else secrets.token_urlsafe(32)
        self.stopped = False

    def matches_token(self, token):
        return (isinstance(token, str) and bool(token)
                and secrets.compare_digest(token.encode("utf-8", "replace"), self.token.encode()))

    def check_token(self, token):
        if not self.matches_token(token):
            raise RelayRefused(TOKEN_REFUSAL)

    def status(self):
        if not self.address:
            return "waiting"
        if self.answer is not None:
            return "delivered"
        if self.kind == "saml" or self.mode == "oauth" or returns_to_lab(self.address):
            return "ready"
        return "terminal"

    def state(self):
        returns = redirect_of(self.address) if self.kind != "saml" else ""
        return {"active": not self.stopped, "kind": self.kind, "mode": self.mode, "name": self.name,
                "status": self.status(), "address": self.address, "returns": returns,
                "result": self.result, "resets": self.resets, "opened": self.opened == self.address,
                "token": self.token}


def _idle_state(view):
    return {"active": False, "kind": view, "mode": "", "name": "", "status": "waiting",
            "address": "", "returns": "", "result": "", "resets": 0, "opened": False, "token": ""}


class RelayEngine:
    """One engine with one active session per view; both views share every state transition."""

    def __init__(self):
        self._sessions = {view: None for view in VIEWS}
        self._cancelled = {}
        self._lock = threading.Lock()

    def _check_view(self, view):
        if not isinstance(view, str) or not view:
            raise ValueError("view is required")
        if view not in VIEWS:
            raise ValueError("view must be saml or oauth")

    def active(self, view):
        self._check_view(view)
        with self._lock:
            return self._sessions[view]

    def _require(self, view):
        session = self.active(view)
        if session is None:
            raise ValueError("There is no active sign-in in this view.")
        return session

    @contextlib.contextmanager
    def _locked(self, view, token):
        session = self._require(view)
        with session.lock:
            if token is not None:
                session.check_token(token)
            yield session

    def find_session(self, token):
        """Return the active session whose token is token; the hook addresses its session by token."""
        with self._lock:
            sessions = [session for session in self._sessions.values() if session is not None]
        if not sessions:
            raise ValueError("There is no active sign-in in this view.")
        for session in sessions:
            if session.matches_token(token):
                return session
        raise RelayRefused(TOKEN_REFUSAL)

    def _prune_cancelled(self, now):
        for token in [token for token, expiry in self._cancelled.items() if expiry <= now]:
            del self._cancelled[token]

    def start(self, kind, mode="", name="", address="", token=None):
        self._check_view(kind)
        if not isinstance(mode, str) or not isinstance(name, str) or not isinstance(address, str):
            raise ValueError("mode, name and address must be strings")
        if token is not None:
            _check_relay_token(token)
        if kind == "saml":
            if mode not in ("", "saml"):
                raise ValueError("The SAML view runs in saml mode.")
            mode = "saml"
            if not address:
                raise ValueError("This is not a complete address.")
            address = sign_in_address(address)
        else:
            if mode not in OAUTH_MODES:
                raise ValueError("The OAuth view mode must be run-tool, run-any or oauth.")
            if mode == "oauth":
                if not address:
                    raise ValueError("This is not a complete address.")
                address = sign_in_address(address)
                _address(redirect_of(address))  # an OAuth address needs a redirect_uri to compare the answer with
            elif address:
                address = sign_in_address(address)
        session = RelaySession(kind, mode, name, address, token)
        with self._lock:
            if self._sessions[kind] is not None:
                raise ValueError("A sign-in is already running in this view.")
            if token is not None:
                self._prune_cancelled(time.monotonic())
                if token in self._cancelled:
                    raise ValueError(_TOKEN_CANCELLED)
            self._sessions[kind] = session
        return session

    def state(self, view):
        self._check_view(view)
        with self._lock:
            session = self._sessions[view]
        return _idle_state(view) if session is None else session.state()

    def _take_address(self, session, text):
        if not isinstance(text, str):
            raise ValueError("invalid request")
        if session.mode not in _RUN_MODES:
            raise ValueError("This command has its sign-in address.")
        address = sign_in_address(text)
        # A new address starts the next sign-in of a run view after a delivery.
        session.address, session.answer, session.result = address, None, ""
        session.answered.clear()
        return session.state()

    def take_address(self, view, text, token=None):
        with self._locked(view, token) as session:
            return self._take_address(session, text)

    def sign_in(self, view, text, token=None):
        with self._locked(view, token) as session:
            if not isinstance(text, str):
                raise ValueError("invalid request")
            if session.mode in _RUN_MODES or text != session.address:
                self._take_address(session, text)
            session.opened = session.address
            return session.state()

    def answer(self, view, text, token=None):
        with self._locked(view, token) as session:
            if not isinstance(text, str):
                raise ValueError("invalid request")
            if session.status() != "ready":
                raise ValueError(_ANSWER_REFUSAL[session.status()])
            if session.mode == "saml":
                session.answer = saml_response(text)
            else:
                answer = check_answer(session.address, text)
                status = deliver(session.address, answer) if session.mode in _RUN_MODES else 200
                error = provider_error(answer)
                session.result = (f"The sign-in provider refused: {error}" if error
                                  else "The command closed the connection without a reply. Read the terminal." if not status
                                  else f"The command answered with HTTP {status}. Read the terminal." if status >= 400 else "")
                session.answer = answer
            state = session.state()
            session.answered.set()
            return state

    def reset(self, view, token=None):
        with self._locked(view, token) as session:
            if session.mode not in _RUN_MODES:
                raise ValueError("This command has its sign-in address.")
            session.address, session.answer, session.result, session.opened = "", None, "", None
            session.answered.clear()
            session.resets += 1
            return session.state()

    def wait_for_answer(self, session, timeout=None):
        """Wait until the session has an answer; return (answer, state), or (None, state) on timeout or stop.

        saml returns (SAMLResponse, RelayState) and oauth a returned address string. A single-shot
        session (saml, oauth) is cleared as its answer is collected; run views keep the state.
        """
        if timeout is None:
            timeout = WAIT
        ready = session.answered.wait(timeout)
        with session.lock:
            answer = session.answer if ready else None
            state = session.state()
            if answer is not None and session.mode in ("saml", "oauth"):
                session.stopped = True
                with self._lock:
                    if self._sessions.get(session.kind) is session:
                        self._sessions[session.kind] = None
                session.answer = None
                state["active"] = False
            elif answer is not None:
                session.answered.clear()  # a run view waits for its next delivery
            return answer, state

    def stop(self, session, token=None):
        if session is None:
            return
        with session.lock:
            if token is not None:
                session.check_token(token)
            session.stopped = True
            session.answer = None
            with self._lock:
                if self._sessions.get(session.kind) is session:
                    self._sessions[session.kind] = None
            session.answered.set()

    def cancel(self, token):
        """Cancel a token whose start has not stored a session; a matching active session is stopped."""
        _check_relay_token(token)
        now = time.monotonic()
        with self._lock:
            self._prune_cancelled(now)
            session = next((session for session in self._sessions.values()
                            if session is not None and session.matches_token(token)), None)
            if session is None:
                if len(self._cancelled) >= _CANCELLED_MAX:
                    self._cancelled.pop(next(iter(self._cancelled)), None)
                self._cancelled[token] = now + CANCEL_WAIT
                return
        self.stop(session, token=token)

    def stop_all(self):
        """Detach every active session, then stop and clear each one."""
        with self._lock:
            sessions = [session for session in self._sessions.values() if session is not None]
            for view in VIEWS:
                self._sessions[view] = None
        for session in sessions:
            with session.lock:
                session.stopped = True
                session.answer = None
                session.answered.set()


engine = RelayEngine()


def start(kind, mode="", name="", address="", token=None):
    return engine.start(kind, mode, name, address, token)


def active(view):
    return engine.active(view)


def state(view):
    return engine.state(view)


def take_address(view, text, token=None):
    return engine.take_address(view, text, token)


def sign_in(view, text, token=None):
    return engine.sign_in(view, text, token)


def answer(view, text, token=None):
    return engine.answer(view, text, token)


def reset(view, token=None):
    return engine.reset(view, token)


def wait_for_answer(session, timeout=None):
    return engine.wait_for_answer(session, timeout)


def stop(session, token=None):
    return engine.stop(session, token)


def cancel(token):
    return engine.cancel(token)


def stop_all():
    return engine.stop_all()


def find_session(token):
    return engine.find_session(token)


def check_token(session, token):
    session.check_token(token)
