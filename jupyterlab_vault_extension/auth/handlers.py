"""Auth routes mounted in the Jupyter server: `<base>/jupyterlab-vault-extension/auth/<action>`.

One handler dispatches on the action, mirroring the JSON shapes of the old standalone
bridge Handler. Blocking profile, vault and renewal work runs in a thread so the server
event loop keeps serving the lab.
"""

import asyncio
import contextlib
import json
import logging
import math
import threading
import time
import urllib.error
import urllib.parse

from jupyter_server.base.handlers import APIHandler
from jupyter_server.utils import url_path_join
import tornado

from .. import cli as _cli
from ..routes import json_body
from . import bridge, page, relay
from .bridge import (
    _CliFail,
    _device_secrets,
    _local_secret_values,
    _redact_renew_error,
    _request_secrets,
    _usage_method,
    _usage_reason,
)

RENEW_INTERVAL_MS = 60_000
IDLE_OFF_S = 600  # seconds without an auth route request before the bridge turns off
_idle_lock = threading.Lock()
_last_activity = None  # time.monotonic() of the last authenticated auth route request
_asleep = False  # turned off by idle, so the next auth route request starts the loop again
_renewal_callback = None
_renewal_loop = None
_stop_server_app = None
_server_app = None
_KNOWN_ERRORS = (ValueError, _CliFail, urllib.error.HTTPError, SystemExit)


def _seed_vault_client():
    """Point the in-process vault client at the running server itself."""
    if _server_app is None:
        return
    info = _server_app.server_info()
    if info.get("port"):
        _cli._found = (_cli._base_url(info), _cli._token(info))


def _field(body, key):
    if key not in body:
        raise ValueError(f"{key} is required")
    return body[key]


def _count_web(cli_header, action, method, result):
    # The CLI counts its own commands, so it sets this header on its route calls.
    if cli_header != "1":
        bridge.count_usage("web", action, method, result)


def _vault_categories():
    """The vault categories through the server's VaultService; empty while locked or failing."""
    try:
        from ..vault import handlers as vault_handlers
        return bridge._vault_category_names(vault_handlers._service.list_entries())
    except (Exception, SystemExit):
        return []


def _start(profile):
    if profile not in bridge.saml_names():
        raise ValueError(f"unknown profile {profile!r}")
    cfg = bridge.az.read_profile(profile)
    return {"url": bridge.az.build_login_url(cfg["azure_tenant_id"], cfg["azure_app_id_uri"])}


def _portal_device(body):
    if body.get("disable") is True:
        return bridge.portal_device_disable(body.get("profile"))
    if body.get("cancel") is True:
        return bridge.portal_device_cancel(body.get("profile"))
    return bridge.portal_device_start(body.get("profile"))


def _portal_device_usage(body):
    suffix = ("disable" if body.get("disable") is True
              else "cancel" if body.get("cancel") is True else "start")
    return "portal-device-" + suffix


_ACTIONS = {
    "profiles": {"GET": lambda profile: bridge.profiles()},
    "group-colours": {"GET": lambda profile: bridge.group_colours()},
    "token": {"GET": lambda profile: bridge.cached_secret_payload(profile),
              "header": ("X-AWS-Bridge-Token", "1"), "counted": True, "local_secrets": True},
    "vault-categories": {"GET": lambda profile: {"categories": _vault_categories()}},
    "config-candidates": {"GET": lambda profile: {"profiles": bridge.config_candidates()}},
    "portal-device": {"GET": lambda profile: bridge.portal_device_status(profile),
                      "POST": _portal_device, "device_secrets": True,
                      "usage": _portal_device_usage},
    "start": {"GET": _start},
    "saml": {"POST": lambda body: bridge.login(_field(body, "profile"), _field(body, "saml"))},
    "portal": {"POST": lambda body: bridge.portal_login(_field(body, "profile"), _field(body, "payload"))},
    "settings": {"POST": lambda body: bridge.settings(_field(body, "profile"), _field(body, "cache_token"))},
    "config": {"POST": lambda body: bridge._route_config(body)},
    "configure": {"POST": lambda body: bridge.configure(body)},
    "remove": {"POST": lambda body: bridge.remove(body.get("profile"))},
    "rename": {"POST": lambda body: bridge.rename(body.get("profile"), body.get("name"))},
    "renew": {"POST": lambda body: bridge.renew_now(body.get("profile"))},
    "group-colour": {"POST": lambda body: bridge.group_colour(body.get("group"), body.get("colour"))},
    "page": {"GET": lambda profile: page.PAGE, "raw": "text/html; charset=utf-8"},
    "favicon": {"GET": lambda profile: page.ICON, "raw": "image/svg+xml"},
}

def _error_reply(verb, route, e, profile, secrets):
    """Log one failed route request redacted once and return its (status, payload) reply."""
    if isinstance(e, _KNOWN_ERRORS):
        message = _redact_renew_error(e, profile, secrets)
        bridge.log_line(logging.ERROR, f"{verb} {route} failed: {message}")
        return (403 if isinstance(e, relay.RelayRefused) else 400), {"error": message}
    bridge.log_line(logging.ERROR, f"{verb} {route} failed: {type(e).__name__}")
    return 500, {"error": "internal error"}


def _post(action, body, cli_header):
    route = "/" + action
    spec = _ACTIONS[action]
    pending = None
    usage_action = action
    method, outcome = "-", "ok"
    try:
        if not isinstance(body, dict):
            raise ValueError("the request body must be a JSON object")
        pending = bridge.PENDING.get(body.get("profile"))
        if "usage" in spec:
            usage_action = spec["usage"](body)
        method = _usage_method(body.get("profile"), body.get("method"))
        status, payload = 200, spec["POST"](body)
    except (Exception, SystemExit) as e:
        profile = (body.get("profile") if isinstance(body, dict)
                   and isinstance(body.get("profile"), str) else None)
        secrets = (_device_secrets([pending])
                   if spec.get("device_secrets") and isinstance(pending, dict) else [])
        secrets += _request_secrets(route, body)
        if profile:
            secrets += _local_secret_values(profile)
        status, payload = _error_reply("POST", route, e, profile, secrets)
        outcome = _usage_reason(e)
    _count_web(cli_header, usage_action, method, outcome)
    return status, payload


def _get(action, profile, cli_header):
    route = "/" + action
    spec = _ACTIONS[action]
    counted = spec.get("counted", False)
    token_method = _usage_method(profile) if counted else "-"
    pending = None
    outcome = "ok"
    try:
        if spec.get("device_secrets"):
            pending = bridge.PENDING.get(profile)
        status, payload = 200, spec["GET"](profile)
    except (Exception, SystemExit) as e:
        secrets = []
        if spec.get("device_secrets") and isinstance(pending, dict):
            secrets = _device_secrets([pending])
        elif spec.get("local_secrets"):
            secrets = _local_secret_values(profile)
        status, payload = _error_reply("GET", route, e, profile, secrets)
        outcome = _usage_reason(e)
    if counted:
        _count_web(cli_header, action, token_method, outcome)
    return status, payload


def _relay_secrets(body):
    # The answer text of a request is never echoed into an error message or the log.
    value = body.get("text") if isinstance(body, dict) else None
    if not isinstance(value, str) or not value:
        return []
    compact = "".join(value.split())
    return [value] if compact == value else [value, compact]


def _relay_timeout(value):
    if value in (None, ""):
        return relay.WAIT
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        raise ValueError("timeout must be a number of seconds") from None
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError("timeout must be a non-negative number of seconds")
    return min(seconds, relay.WAIT)


def _relay_start(body, token):
    return 200, relay.start(body.get("view"), body.get("mode", ""), body.get("name", ""),
                            body.get("address", ""), token=body.get("token")).state()


def _relay_address(body, token):
    raw_view = body.get("view")
    # The hook sends only text and its session token, so the token picks the session.
    if raw_view in (None, ""):
        session = relay.find_session(token)
        return 200, relay.take_address(session.kind, body.get("text"), token=token)
    return 200, relay.take_address(raw_view, body.get("text"), token=token)


def _relay_stop(body, token):
    view = body.get("view")
    session = relay.engine.active(view)
    if session is not None:
        relay.stop(session, token=token)
    elif token:
        relay.cancel(token)
    return 200, relay.state(view)


def _relay_reset(body, token):
    return 200, relay.reset(body.get("view"), token=token)


def _relay_sign_in(body, token):
    return 200, relay.sign_in(body.get("view"), body.get("text"), token=token)


def _relay_answer(body, token):
    return 200, relay.answer(body.get("view"), body.get("text"), token=token)


def _relay_state(view, timeout, token):
    return 200, relay.state(view)


def _relay_wait(view, timeout, token):
    session = relay.active(view)
    seconds = _relay_timeout(timeout)
    if session is None:
        return 404, {"error": "no active sign-in in this view"}
    relay.check_token(session, token)
    answer, state = relay.wait_for_answer(session, seconds)
    if answer is None:
        state["timed_out"] = not session.stopped
        state["answer"] = None
        state["relay_state"] = ""
        return 200, state
    if state["kind"] == "saml":
        response, relay_state = answer
    else:
        response, relay_state = answer, ""
    state["timed_out"] = False
    state["answer"] = response
    state["relay_state"] = relay_state
    return 200, state


_RELAY_ACTIONS = {
    "relay-state": {"GET": _relay_state},
    "relay-wait": {"GET": _relay_wait},
    "relay-start": {"POST": _relay_start},
    "relay-stop": {"POST": _relay_stop},
    "relay-address": {"POST": _relay_address},
    "relay-sign-in": {"POST": _relay_sign_in},
    "relay-answer": {"POST": _relay_answer},
    "relay-reset": {"POST": _relay_reset},
}
RELAY_GET_ACTIONS = tuple(action for action, spec in _RELAY_ACTIONS.items() if "GET" in spec)
RELAY_POST_ACTIONS = tuple(action for action, spec in _RELAY_ACTIONS.items() if "POST" in spec)
# One route table for both the handler dispatch and the guard tests.
ROUTES = {action: tuple(method for method in ("GET", "POST") if method in spec)
          for action, spec in {**_ACTIONS, **_RELAY_ACTIONS}.items()}


def _relay_post(action, body, token):
    secrets = _relay_secrets(body)
    try:
        if not isinstance(body, dict):
            raise ValueError("the request body must be a JSON object")
        return _RELAY_ACTIONS[action]["POST"](body, token)
    except Exception as e:
        return _error_reply("POST", "/" + action, e, None, secrets)


def _relay_get(action, view, timeout, token):
    try:
        return _RELAY_ACTIONS[action]["GET"](view, timeout, token)
    except Exception as e:
        return _error_reply("GET", "/" + action, e, None, [])


class AuthHandler(APIHandler):
    def _reply(self, status, payload):
        self.set_status(status)
        self.set_header("Cache-Control", "no-store")
        self.finish(json.dumps(payload))

    def _reply_raw(self, status, body, content_type):
        self.set_status(status)
        self.set_header("Cache-Control", "no-store")
        if content_type.startswith("text/html"):
            # The policy of APIHandler blocks the inline script and style of the page.
            self.set_header("Content-Security-Policy", super(APIHandler, self).content_security_policy)
        self.finish(body, set_content_type=content_type)

    @tornado.web.authenticated
    async def get(self, action):
        _note_activity()
        _seed_vault_client()
        if action not in ROUTES or "GET" not in ROUTES[action]:
            return self._reply(404, {"error": "not found"})
        if action in RELAY_GET_ACTIONS:
            view = self.get_query_argument("view", "")
            timeout = self.get_query_argument("timeout", "")
            token = self.request.headers.get("X-Auth-Relay-Token", "")
            if action == "relay-state":
                status, payload = _relay_get(action, view, timeout, token)
            else:
                status, payload = await asyncio.to_thread(_relay_get, action, view, timeout, token)
            return self._reply(status, payload)
        header = _ACTIONS[action].get("header")
        if header and self.request.headers.get(header[0]) != header[1]:
            return self._reply(403, {"error": "forbidden"})
        profile = self.get_query_argument("profile", "")
        cli_header = self.request.headers.get("X-AWS-Bridge-CLI", "")
        if action in ("page", "favicon"):
            status, payload = _get(action, profile, cli_header)
        else:
            status, payload = await asyncio.to_thread(_get, action, profile, cli_header)
        raw = _ACTIONS[action].get("raw")
        if raw and status == 200:
            return self._reply_raw(status, payload, raw)
        self._reply(status, payload)

    @tornado.web.authenticated
    async def post(self, action):
        _note_activity()
        _seed_vault_client()
        if action not in ROUTES or "POST" not in ROUTES[action]:
            return self._reply(404, {"error": "not found"})
        ctype = self.request.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return self._reply(403, {"error": "Content-Type must be application/json"})
        body = json_body(self)
        if action in RELAY_POST_ACTIONS:
            token = self.request.headers.get("X-Auth-Relay-Token", "")
            status, payload = await asyncio.to_thread(_relay_post, action, body, token)
            return self._reply(status, payload)
        cli_header = self.request.headers.get("X-AWS-Bridge-CLI", "")
        status, payload = await asyncio.to_thread(_post, action, body, cli_header)
        self._reply(status, payload)

    @tornado.web.authenticated
    def options(self, action):
        # APIHandler.options is allow_unauthenticated; auth routes have no public method.
        self._reply(405, {"error": "method not allowed"})

    def on_finish(self):
        # The request line only: no query string, header, body or secret reaches the log.
        with contextlib.suppress(Exception):
            path = urllib.parse.urlsplit(self.request.path).path
            bridge.log_line(logging.INFO,
                            f"request {self.request.remote_ip} {self.request.method} "
                            f"{path} {self.request.version} {self.get_status()}")
        super().on_finish()


def setup_auth_handlers(web_app):
    global _server_app
    base_url = web_app.settings["base_url"]
    pattern = url_path_join(base_url, "jupyterlab-vault-extension", "auth", "([A-Za-z0-9_-]+)")
    web_app.add_handlers(".*$", [(pattern, AuthHandler)])
    _server_app = web_app.settings.get("serverapp")
    bridge._select_state_location()
    bridge.load_cached_secrets()


def run_renew_tick():
    """Run one renewal tick synchronously; tests call this."""
    _seed_vault_client()
    return bridge.renew_tick()


def _note_activity():
    """Record an authenticated auth route request and wake a bridge turned off by idle."""
    global _last_activity, _asleep
    with _idle_lock:
        _last_activity = time.monotonic()
        wake = _asleep
        _asleep = False
    if wake:
        start_renewal_loop()


def idle_sweep(now=None):
    """Turn the bridge off when 10 minutes pass without an auth route request."""
    global _asleep, _last_activity
    now = time.monotonic() if now is None else now
    with _idle_lock:
        if _last_activity is None:
            _last_activity = now
            return False
        if now - _last_activity < IDLE_OFF_S:
            return False
        # Hold the activity lock while stopping, so a concurrent request waits and
        # then starts the renewal loop again.
        relay.stop_all()
        stop_renewal_loop()
        _asleep = True
    return True


async def _renewal_tick():
    if idle_sweep():
        return
    await asyncio.to_thread(run_renew_tick)


def _server_stopping(change):
    if change.get("new"):
        stop_renewal_loop()


def _detach_stop_observer():
    global _stop_server_app
    if _stop_server_app is not None:
        with contextlib.suppress(Exception):
            _stop_server_app.unobserve(_server_stopping, names=["_stopping"])
        _stop_server_app = None


def start_renewal_loop(server_app=None):
    """Start the 60 s renewal tick on this IOLoop; tie its stop to server_app stopping."""
    global _renewal_callback, _renewal_loop, _stop_server_app, _last_activity, _asleep
    with _idle_lock:
        _asleep = False
        if _last_activity is None:
            _last_activity = time.monotonic()
    loop = tornado.ioloop.IOLoop.current()
    if _renewal_callback is None or _renewal_loop is not loop or not _renewal_callback.is_running():
        if _renewal_callback is not None:
            with contextlib.suppress(Exception):
                _renewal_callback.stop()
        _detach_stop_observer()
        callback = tornado.ioloop.PeriodicCallback(_renewal_tick, RENEW_INTERVAL_MS)
        callback.start()
        _renewal_callback, _renewal_loop = callback, loop
    if server_app is not None and _stop_server_app is not server_app and hasattr(server_app, "observe"):
        _detach_stop_observer()
        server_app.observe(_server_stopping, names=["_stopping"])
        _stop_server_app = server_app
    return _renewal_callback


def stop_renewal_loop():
    """Stop the renewal tick; called on server stop or extension unload."""
    global _renewal_callback, _renewal_loop
    if _renewal_callback is not None:
        with contextlib.suppress(Exception):
            _renewal_callback.stop()
        _renewal_callback = None
        _renewal_loop = None
    _detach_stop_observer()
