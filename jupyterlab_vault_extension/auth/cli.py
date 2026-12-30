"""The auth CLI: jupyterlab-vault auth and the kept bridge, azlogin and relay adapters.

The authentication bridge is the extension's one Authentication tab in JupyterLab,
holding the AWS Authentication Bridge, the Generic SAML bridge and the Generic OAuth
bridge. Open it from the vault panel authentication button (shield with checkmark,
title Open authentication) or the command palette Authentication commands Open
authentication, Open AWS bridge, Open SAML bridge and Open OAuth bridge. It runs
inside the JupyterLab server: the auth routes under
<base>/jupyterlab-vault-extension/auth/, the page
<base>/jupyterlab-vault-extension/auth/page?view=chooser|aws|saml|oauth and the 60 s
renewal loop, with no standalone bridge server and no manual start.
After 10 minutes without use while the Authentication tab is not open, the bridge turns
off: the renewal loop stops and active relay sign-ins are cleared; opening the tab or
any auth route call turns it back on.

The kept aws-login-bridge and auth-relay adapters call the same auth routes and
commands; azlogin is the separate headless SAML path.

Every auth subcommand calls the matching extension auth route with the same Jupyter
server discovery as the vault CLI. Commands that need the vault unlock a locked one
through the existing vault client path first, so the passkey:vault-unlock notification
is raised and --timeout bounds the wait. The relay commands keep the answer in memory
only and print it on stdout only for saml and oauth.
"""

import argparse
import contextlib
import json
import math
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import time
import urllib.parse
import webbrowser
from datetime import datetime, timezone

from .. import cli as _cli
from . import _one_line, client, relay
from .client import AuthClientError

WAIT = 600  # seconds relay saml and oauth wait for an answer; tests patch this
ENABLE_POLL = 2.0  # seconds between auto-renew device approval polls
REQUEST_TIMEOUT = client.REQUEST_TIMEOUT
RENEW_TIMEOUT = client.RENEW_TIMEOUT
PORTAL_TIMEOUT = client.PORTAL_TIMEOUT
_UNSET = object()

CONFIG_FIELDS = (
    "region", "azure_tenant_id", "azure_app_id_uri", "azure_default_username",
    "azure_vault_service", "azure_default_role_arn", "portal_account_id",
    "portal_role_name", "portal_start_url", "vault_service",
)
_CONSOLE_BROWSERS = {"www-browser", "lynx", "links", "elinks", "w3m"}


def _bridge():
    from . import bridge
    return bridge


def _say(text):
    print(f"auth-relay: {text}", file=sys.stderr, flush=True)


def _error_line(prefix, text):
    print(f"{prefix}: {_one_line(text)}", file=sys.stderr, flush=True)


# ---- profile text formatting (same rows as the old bridge CLI) ----


def _value(value):
    return "-" if value is None or value == "" else str(value)


def _status_word(p, now=None):
    now = datetime.now(timezone.utc) if now is None else now
    try:
        end = datetime.fromisoformat(p["expires"]) if p.get("expires") else None
    except (TypeError, ValueError):
        end = None
    if end is not None and end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    ms = (end - now).total_seconds() if end is not None else None
    eligible = p.get("kind") == "portal" and p.get("method") == "portal-token"
    auto_renew = eligible and bool(p.get("auto_renew"))
    if not p.get("expires") and not p.get("token"):
        return "Signed out"
    if p.get("token") and auto_renew and (ms is None or ms > 0):
        return "Signed in"
    if ms is None or ms <= 0:
        return "Signed out" if p.get("kind") == "portal" and ms is None else "Expired"
    if p.get("expires_estimated"):
        return "Access keys"
    return "Signed in"


def _auto_state(p):
    if p.get("kind") != "portal" or p.get("method") != "portal-token":
        return None
    if not p.get("auto_renew"):
        return "off"
    if p.get("token"):
        return "on"
    return "not-started" if not p.get("expires") and not p.get("refresh_token") else "broken"


def _flag_fields(p, yes, no, vault_label="token (vault-synced)", portal_only=True):
    fields = []
    if not portal_only or p.get("kind") == "portal":
        fields += [
            (vault_label, yes if p.get("token") else no),
            ("refresh_token (auto-renew)", yes if p.get("refresh_token") else no),
        ]
    fields += [
        ("cache_token", yes if p.get("cache_token") else no),
        ("token_cached", yes if p.get("token_cached") else no),
        ("vault_synced", yes if p.get("vault_synced") else no),
    ]
    return fields


def _profile_row(p):
    parts = [
        f"name={p['name']}", f"kind={p.get('kind', '')}", f"method={p.get('method', '')}",
        f"status={_status_word(p)}", f"expires={_value(p.get('expires'))}",
        f"group={_value(p.get('group'))}", f"auto-renew={_auto_state(p) or '-'}",
    ]
    parts += [f"{key}={value}" for key, value in _flag_fields(p, "yes", "no")]
    return "  ".join(parts)


def _profile_lines(p):
    lines = [
        f"name: {p['name']}",
        f"kind: {p.get('kind', '')}",
        f"method: {p.get('method', '')}",
        f"status: {_status_word(p)}",
        f"expires: {_value(p.get('expires'))}",
        f"account: {_value(p.get('account'))}",
        f"role: {_value(p.get('role'))}",
        f"region: {_value(p.get('region'))}",
        f"group: {_value(p.get('group'))}",
        f"auto-renew: {_auto_state(p) or '-'}",
        f"setup_link: {_value(p.get('setup_link'))}",
    ]
    lines += [f"{key}: {value}" for key, value in _flag_fields(p, "yes", "no")]
    return lines


def _print_profile(p, as_json=False):
    if as_json:
        print(json.dumps(p))
    else:
        print("\n".join(_profile_lines(p)))


def _auto_status_lines(p):
    renewal = p.get("renewal")
    lines = [
        f"profile: {p['name']}",
        f"auto_renew: {'true' if p.get('auto_renew') else 'false'}",
    ]
    lines += [f"{key}: {value}" for key, value in
              _flag_fields(p, "true", "false", "token (vault)", portal_only=False)]
    lines += [
        f"renews: {_value(p.get('renews'))}",
        f"renews_at: {_value(p.get('renews_at'))}",
        f"expires: {_value(p.get('expires'))}",
        f"renewal: {_value(json.dumps(renewal, sort_keys=True) if isinstance(renewal, dict) else renewal)}",
    ]
    return lines


# ---- shared CLI helpers ----


def _list_profiles():
    ps = client.request("GET", "profiles")
    if not isinstance(ps, list):
        raise _cli.Fail("the auth route profiles returned no profile list", "server")
    return ps


def _find_profile(profile, ps=None):
    current = next((p for p in (_list_profiles() if ps is None else ps) if p["name"] == profile), None)
    if current is None:
        raise _cli.Fail(f"profile {profile!r} is not a bridge profile")
    return current


def _profile_reply(result, route):
    if not isinstance(result, dict) or not isinstance(result.get("name"), str):
        raise _cli.Fail(f"the auth route {route} returned no profile", "server")
    return result


def _read_text(source):
    if source == "-":
        return sys.stdin.read()
    try:
        with open(source, encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        raise _cli.Fail(f"cannot read {source}: {e.strerror or e}") from None


def open_in_browser(url):
    """Open url in a graphical browser; False when no graphical browser is available."""
    if sys.platform not in ("win32", "darwin"):
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return False
        try:
            controller = webbrowser.get()
        except Exception:
            return False
        if os.path.basename(getattr(controller, "basename", "") or "") in _CONSOLE_BROWSERS:
            return False
    try:
        return bool(webbrowser.open(url))
    except Exception:
        return False


def _ensure_unlocked(a, route, allow_missing=False):
    """Raise the existing vault unlock notification when locked, and wait as --timeout says."""
    from ..vault import Vault
    from ..vault.client import VaultClientError
    try:
        Vault(timeout=a.timeout).unlock()
    except VaultClientError as e:
        # Sign-in opens a page only; a missing vault is not its failure yet.
        if allow_missing and e.code == "no-vault":
            return
        bridge = _bridge()
        if e.code == "no-server" or str(e).startswith("the vault is not loaded"):
            raise AuthClientError(
                f"cannot reach the auth route {route}: {bridge._one_line(str(e))}",
                "no-server", unreachable=True) from e
        raise _cli.Fail(bridge._one_line(str(e)), e.code or "locked") from e


def _redact_error(error, secrets):
    bridge = _bridge()
    return bridge._redact(bridge._error_text(error), secrets)


def _fail_route(error, secrets=(), profile=None):
    # An unreachable route is re-raised as is; any other failure becomes one redacted _cli.Fail.
    if error.unreachable:
        raise error
    if profile is not None:
        raise _cli.Fail(_bridge()._redact_renew_error(error, profile, secrets)) from error
    raise _cli.Fail(_redact_error(error, secrets)) from error


# ---- usage accounting and command wrapping ----


def _unreachable(error):
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if isinstance(error, AuthClientError) and error.unreachable:
            return True
        error = getattr(error, "__cause__", None) or getattr(error, "__context__", None)
    return False


def _record(a, error):
    action = getattr(a, "usage_action", None)
    # An unreachable server or route exits without writing anything, usage included.
    if not action or _unreachable(error):
        return
    bridge = _bridge()
    method = bridge._usage_method(getattr(a, "profile", None), getattr(a, "method", None))
    result = bridge._usage_reason(error) if error is not None else "ok"
    bridge.count_usage("cli", action, method, result)


def _counted(fn):
    def run(a):
        from . import bridge
        bridge._select_state_location()
        try:
            code = fn(a)
        except AuthClientError as e:
            _record(a, e)
            raise _cli.Fail(str(e), e.code or "server") from None
        except _cli.Fail as e:
            _record(a, e)
            raise
        except SystemExit as e:
            _record(a, e)
            raise
        except Exception as e:
            _record(a, e)
            raise _cli.Fail(bridge._error_text(e)) from None
        _record(a, getattr(a, "failure", "command failed") if code else None)
        return code
    return run


# ---- bridge commands ----


def cmd_profiles(a):
    ps = _list_profiles()
    if a.json:
        print(json.dumps(ps))
    elif ps:
        for p in ps:
            print(_profile_row(p))
    else:
        print("no bridge profiles")
    return 0


def cmd_candidates(a):
    data = client.request("GET", "config-candidates")
    candidates = data.get("profiles") if isinstance(data, dict) else None
    if not isinstance(candidates, list):
        raise _cli.Fail("the auth route config-candidates gave no list", "server")
    if a.json:
        print(json.dumps({"profiles": candidates}))
    elif candidates:
        for c in candidates:
            print(f"name={c['name']}  method_hint={_value(c.get('method_hint'))}  region={_value(c.get('region'))}")
    else:
        print("no config candidates")
    return 0


def cmd_configure(a):
    body = {"profile": a.profile, "method": a.method}
    if a.setup_link is not None:
        body["setup_link"] = a.setup_link
    if a.group is not None:
        body["group"] = a.group
    if a.vault_category is not None:
        body["vault_category"] = a.vault_category
    if a.auto_renew is not None:
        if a.auto_renew and a.method != "portal-token":
            raise _cli.Fail(f"profile {a.profile!r} is not an eligible portal-token profile")
        body["auto_renew"] = a.auto_renew
    if getattr(a, "cache", None) is not None:
        if a.cache not in ("on", "off"):
            raise _cli.Fail("--cache must be on or off")
        body["cache_token"] = a.cache == "on"
    for key in CONFIG_FIELDS:
        value = getattr(a, key)
        if value is not None:
            body[key] = value
    result = _profile_reply(client.request("POST", "configure", body), "configure")
    _print_profile(result, a.json)
    return 0


def cmd_set(a):
    current = _find_profile(a.profile)
    method = a.method if a.method is not None else current["method"]
    if a.setup_link is not None:
        link = a.setup_link
    else:
        state = _bridge().read_state().get(a.profile, {})
        link = state.get("setup_link", "") if isinstance(state, dict) else ""
    if a.auto_renew is None:
        auto_renew = _UNSET
    elif a.auto_renew in ("on", "off"):
        auto_renew = a.auto_renew == "on"
    else:
        raise _cli.Fail("--auto-renew must be on or off")
    if auto_renew is True and (current.get("kind") != "portal" or method != "portal-token"):
        raise _cli.Fail(f"profile {a.profile!r} is not an eligible portal-token profile")
    group = a.group if a.group is not None else _UNSET
    region = a.region if a.region is not None else _UNSET
    vault_category = a.vault_category if a.vault_category is not None else _UNSET
    cache_arg = getattr(a, "cache", None)
    if cache_arg is not None and cache_arg not in ("on", "off"):
        raise _cli.Fail("--cache must be on or off")
    cache_token = _UNSET if cache_arg is None else cache_arg == "on"
    body = {"profile": a.profile, "method": method, "setup_link": link}
    if auto_renew is not _UNSET:
        body["auto_renew"] = auto_renew
    if group is not _UNSET:
        body["group"] = group
    if region is not _UNSET:
        body["region"] = region
    if vault_category is not _UNSET:
        body["vault_category"] = vault_category
    if cache_token is not _UNSET:
        body["cache_token"] = cache_token
    for key in CONFIG_FIELDS:
        if key == "region":
            continue
        value = getattr(a, key, None)
        if value is not None:
            body[key] = value
    result = _profile_reply(client.request("POST", "config", body), "config")
    _print_profile(result, a.json)
    return 0


def cmd_remove(a):
    result = client.request("POST", "remove", {"profile": a.profile})
    if not isinstance(result, dict) or "removed" not in result:
        raise _cli.Fail("the auth route remove returned no profile", "server")
    print(f"removed {result['removed']}")
    return 0


def cmd_rename(a):
    result = _profile_reply(
        client.request("POST", "rename", {"profile": a.profile, "name": a.new_name},
                       timeout=RENEW_TIMEOUT), "rename")
    _print_profile(result, a.json)
    return 0


def cmd_cache(a):
    if a.state not in ("on", "off"):
        raise _cli.Fail("cache state must be on or off")
    result = client.request("POST", "settings",
                            {"profile": a.profile, "cache_token": a.state == "on"})
    if not isinstance(result, dict) or "profile" not in result:
        raise _cli.Fail("the auth route settings returned no profile", "server")
    if a.json:
        print(json.dumps(result))
    else:
        print(f"cache_token {'on' if result['cache_token'] else 'off'} for {result['profile']}")
    return 0


def cmd_token(a):
    payload = client.request("GET", "token", params={"profile": a.profile}, token=True)
    if not isinstance(payload, dict) or payload.get("error"):
        error = payload.get("error") if isinstance(payload, dict) else None
        raise _cli.Fail(_one_line(error) if error else "the auth route token gave no secret", "server")
    if a.json:
        print(json.dumps(payload))
        return 0
    if payload.get("kind") == "portal-token":
        token = payload.get("token")
        if not isinstance(token, str) or not token:
            raise _cli.Fail("the auth route token returned no cached token", "server")
        print(token)
    else:
        creds = payload.get("credentials")
        if not isinstance(creds, dict):
            raise _cli.Fail("the auth route token returned no credentials", "server")
        print(json.dumps(creds, separators=(",", ":")))
    return 0


def cmd_sign_in(a):
    p = _find_profile(a.profile)
    method = p.get("method")
    if method == "saml-azlogin":
        raise _cli.Fail(f"profile {a.profile} uses saml-azlogin; run azlogin {a.profile}")
    if method == "static-vault":
        raise _cli.Fail(f"profile {a.profile} uses static-vault; static keys have no sign-in")
    _ensure_unlocked(a, "start", allow_missing=True)
    if method == "portal-token":
        url = p.get("setup_link") or p.get("start_url") or ""
    elif method == "saml-passkey" and not p.get("setup_link_set"):
        reply = client.request("GET", "start", params={"profile": a.profile})
        url = reply.get("url") if isinstance(reply, dict) else ""
        if not isinstance(url, str) or not url:
            raise _cli.Fail("the auth route start returned no URL", "server")
    else:
        url = p.get("setup_link") or ""
    if not url:
        raise _cli.Fail(f"no setup link is configured for profile {a.profile!r}")
    if open_in_browser(url):
        print(f"Opened sign-in page for {a.profile}")
    else:
        print(f"Open in browser: {url}")
    return 0


def _submit_sign_in(a, route, payload, secrets):
    _ensure_unlocked(a, route)
    try:
        result = client.request("POST", route, payload, timeout=RENEW_TIMEOUT)
    except AuthClientError as e:
        raise _cli.Fail(_redact_error(e, secrets)) from e
    if not isinstance(result, dict) or "role" not in result:
        raise _cli.Fail(f"the auth route {route} returned no sign-in result", "server")
    return result


def cmd_saml(a):
    raw = _read_text(a.source)
    text = raw.strip()
    secrets = [raw, text, "".join(raw.split())]
    if "%" in text:
        secrets.append(urllib.parse.unquote(text))
    result = _submit_sign_in(a, "saml", {"profile": a.profile, "saml": text}, secrets)
    print(f"signed in {result.get('profile')}, role={result.get('role')}, expires={result.get('expires')}")
    return 0


def cmd_portal(a):
    raw = _read_text(a.source)
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = raw
    bridge = _bridge()
    secrets = [raw, raw.strip()]
    if isinstance(payload, dict):
        for key in ("token", "aws_access_key_id", "aws_secret_access_key", "aws_session_token",
                    "password", "refresh_token", "client_secret", "device_code", "user_code"):
            value = payload.get(key)
            if isinstance(value, str) and value:
                secrets.append(value)
    for pattern in bridge.PORTAL_RE.values():
        for match in re.finditer(pattern, raw, re.I):
            secrets.append(match.group(1))
    result = _submit_sign_in(a, "portal", {"profile": a.profile, "payload": payload}, secrets)
    print(f"signed in {result.get('profile')}, role={result.get('role')}, expires={result.get('expires')}, "
          f"token={'yes' if result.get('token') else 'no'}")
    return 0


def _renew_profile(profile):
    bridge = _bridge()
    known = bridge._local_secret_values(profile)
    try:
        result = client.request("POST", "renew", {"profile": profile}, timeout=RENEW_TIMEOUT)
    except AuthClientError as e:
        _fail_route(e, known, profile)
    if not isinstance(result, dict):
        raise _cli.Fail("the auth route renew returned no result", "server")
    return result.get("expires")


def cmd_renew(a):
    _ensure_unlocked(a, "renew")
    expires = _renew_profile(a.profile)
    print(f"renewed {a.profile} until {expires}", flush=True)
    return 0


def _auto_failed(a, name, error):
    prefix = getattr(a, "error_prefix", "aws-login-bridge")
    if not error.startswith(f"renewal of {name} failed:"):
        error = f"renewal of {name} failed: {error}"
    _error_line(prefix, error)


def cmd_auto_status(a):
    ps = _list_profiles()
    if a.profile:
        selected = [_find_profile(a.profile, ps)]
    else:
        selected = [p for p in ps if p.get("kind") == "portal" and p.get("method") == "portal-token"]
    if a.json:
        print(json.dumps(selected))
    elif selected:
        print("\n\n".join("\n".join(_auto_status_lines(p)) for p in selected))
    else:
        print("no eligible portal profiles")
    return 0


def cmd_auto_now(a):
    if a.profile is not None:
        return cmd_renew(a)
    ps = _list_profiles()
    selected = [p for p in ps if p.get("kind") == "portal" and p.get("method") == "portal-token"
                and p.get("auto_renew") and p.get("token")]
    if not selected:
        print("no auto-renew profiles to renew")
        return 0
    _ensure_unlocked(a, "renew")
    bridge = _bridge()
    failed = False
    for p in selected:
        name = p["name"]
        known = bridge._local_secret_values(name)
        try:
            expires = _renew_profile(name)
            print(f"renewed {name} until {expires}", flush=True)
        except (AuthClientError, _cli.Fail) as e:
            if isinstance(e, AuthClientError) and e.unreachable:
                raise
            a.failure = e
            _auto_failed(a, name, bridge._redact_renew_error(e, name, known))
            failed = True
    return 1 if failed else 0


def _auto_switch(a, on):
    p = _find_profile(a.profile)
    if p.get("kind") != "portal" or p.get("method") != "portal-token":
        raise _cli.Fail(f"profile {a.profile!r} is not an eligible portal-token profile")
    state = _bridge().read_state().get(a.profile, {})
    link = state.get("setup_link", "") if isinstance(state, dict) else ""
    _profile_reply(
        client.request("POST", "config", {
            "profile": a.profile, "method": p["method"], "setup_link": link, "auto_renew": on}),
        "config")
    print(f"auto-renew {'on' if on else 'off'} for {a.profile}")
    return 0


def cmd_auto_on(a):
    return _auto_switch(a, True)


def cmd_auto_off(a):
    return _auto_switch(a, False)


def _device_cancel(a, profile):
    with contextlib.suppress(Exception, SystemExit):
        client.request("POST", "portal-device", {"profile": profile, "cancel": True},
                       timeout=PORTAL_TIMEOUT)


def _print_device_code(start):
    code = start.get("user_code") if isinstance(start, dict) else None
    if isinstance(code, str) and code:
        print(f"Approval code: {code}", flush=True)
        print("Compare this code with the code on the AWS approval page.", flush=True)


def cmd_auto_enable(a):
    bridge = _bridge()
    profile = a.profile
    _ensure_unlocked(a, "portal-device")
    try:
        start = client.request("POST", "portal-device", {"profile": profile}, timeout=PORTAL_TIMEOUT)
    except AuthClientError as e:
        _fail_route(e)
    if not isinstance(start, dict) or not start.get("url"):
        _device_cancel(a, profile)
        raise _cli.Fail("no approval URL returned; use the Auto-renew switch on the bridge page")
    secrets = bridge._device_secrets([start])
    if not open_in_browser(start["url"]):
        _device_cancel(a, profile)
        raise _cli.Fail("could not open the approval page in the browser; use the Auto-renew switch on the bridge page")
    print("Opened approval page in the browser; waiting for approval...", flush=True)
    _print_device_code(start)
    try:
        expires_in = float(start.get("expires_in", 600))
    except (TypeError, ValueError):
        expires_in = 600.0
    if not math.isfinite(expires_in) or expires_in < 0:
        expires_in = 600.0
    remaining = expires_in
    while True:
        try:
            status = client.request("GET", "portal-device", params={"profile": profile},
                                    timeout=PORTAL_TIMEOUT)
        except AuthClientError as e:
            _device_cancel(a, profile)
            _fail_route(e, secrets)
        if isinstance(status, dict) and status.get("status") == "done":
            print(f"auto-renew enabled for {profile}")
            return 0
        if remaining <= 0:
            _device_cancel(a, profile)
            raise _cli.Fail("the device login expired")
        delay = min(ENABLE_POLL, remaining)
        time.sleep(delay)
        remaining -= delay


def cmd_auto_disable(a):
    try:
        result = client.request("POST", "portal-device",
                                {"profile": a.profile, "disable": True}, timeout=PORTAL_TIMEOUT)
    except AuthClientError as e:
        _fail_route(e)
    if not isinstance(result, dict):
        raise _cli.Fail("the auth route portal-device returned no result", "server")
    print(f"auto-renew disabled for {a.profile}")
    return 0


def _log_files(path):
    """Rotated bridge logs oldest to newest, then the current log; dated and numeric suffixes."""
    directory, base = os.path.split(path)
    try:
        names = os.listdir(directory or ".")
    except OSError:
        names = []
    dated, numeric, other = [], [], []
    for name in names:
        if not name.startswith(base + "."):
            continue
        suffix = name[len(base) + 1:]
        full = os.path.join(directory, name)
        if not os.path.isfile(full):
            continue
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", suffix):
            dated.append((suffix, full))
        elif suffix.isdigit():
            numeric.append((int(suffix), full))
        else:
            other.append(full)
    dated.sort(key=lambda item: item[0])
    numeric.sort(key=lambda item: -item[0])
    try:
        other.sort(key=lambda name: (os.path.getmtime(name), name))
    except OSError:
        other.sort()
    files = [name for _, name in numeric] + other + [name for _, name in dated]
    if os.path.isfile(path):
        files.append(path)
    return files


def cmd_logs(a):
    path = _bridge()._log_path()
    if a.path:
        print(path)
        return 0
    existing = _log_files(path)
    if not existing:
        print(f"no bridge log at {path}")
        return 0
    count = max(0, a.lines)
    if not count:
        return 0
    lines = []
    for name in reversed(existing):
        try:
            with open(name, "r", encoding="utf-8", errors="replace") as fh:
                chunk = fh.read().splitlines()
        except OSError:
            continue
        lines = (chunk + lines)[-count:]
        if len(lines) == count:
            break
    if lines:
        print("\n".join(lines))
    return 0


def cmd_usage(a):
    days = _bridge()._read_usage()
    if a.json:
        print(json.dumps({"schema": 1, "days": days}))
        return 0
    total, last = {}, {}
    for day in sorted(days):
        for key, n in days[day].items():
            total[key], last[key] = total.get(key, 0) + n, day
    for key in sorted(total, key=lambda key: (key.endswith(" ok"), -total[key], key)):
        print(f"{total[key]}  {key}  last {last[key]}")
    if not total:
        print("no usage counted")
    return 0


def cmd_migrate(a):
    moved = _bridge().migrate_legacy_data()
    if moved:
        print(f"migrated legacy bridge data to {_bridge()._data_dir()}")
    else:
        print("no legacy bridge data to migrate")
    return 0


# ---- relay commands ----


def _relay_command(fn):
    def run(a):
        try:
            return fn(a)
        except KeyboardInterrupt:
            return 130
        except AuthClientError as e:
            _say(_one_line(str(e)))
            return 1
        except SystemExit:
            raise
        except Exception as e:
            _say(_one_line(str(e)) or type(e).__name__)
            return 1
    return run


def _relay_start(view, mode, name, address, token=None):
    body = {"view": view, "mode": mode, "name": name, "address": address}
    if token is not None:
        body["token"] = token
    state = client.request("POST", "relay-start", body, timeout=REQUEST_TIMEOUT)
    if not isinstance(state, dict) or not isinstance(state.get("token"), str) or not state["token"]:
        raise AuthClientError("the auth route relay-start returned no session", "server")
    return state


def _relay_wait(view, token):
    timeout = float(WAIT)
    res = client.request("GET", "relay-wait",
                         params={"view": view, "timeout": f"{timeout:g}"},
                         relay_token=token, timeout=timeout + 30)
    if not isinstance(res, dict):
        raise AuthClientError("the auth route relay-wait returned no state", "server")
    return res


def _relay_reset(view, token):
    state = client.request("POST", "relay-reset", {"view": view}, relay_token=token,
                           timeout=REQUEST_TIMEOUT)
    if not isinstance(state, dict):
        raise AuthClientError("the auth route relay-reset returned no state", "server")
    return state


def _relay_stop(view, token):
    with contextlib.suppress(Exception, SystemExit):
        client.request("POST", "relay-stop", {"view": view}, relay_token=token,
                       timeout=REQUEST_TIMEOUT)


def _page_url(view):
    try:
        base = _cli._server()[0]
    except SystemExit:
        return ""
    path = urllib.parse.urlsplit(base).path.rstrip("/")
    return f"{path}/jupyterlab-vault-extension/auth/page?view={view}"


def _tell_page(view):
    _say(f"sign-in page {_page_url(view)} under the lab's address in the browser")


@contextlib.contextmanager
def _relay_session(view, mode, name, address=""):
    # Discovery runs with the former SIGINT handler: Ctrl-C here ends the command before any request.
    client.server("relay-start")
    chosen = secrets.token_urlsafe(32)
    # The server opens the session before its reply is read: Ctrl-C waits until the token is known.
    previous = signal.getsignal(signal.SIGINT)
    token = None
    held = False

    def hold(*_):
        nonlocal held
        held = True

    def stop_while_held(which):
        # Ctrl-C during the final stop waits for it, then ends the command; the signal is not lost.
        nonlocal held
        signal.signal(signal.SIGINT, hold)
        try:
            _relay_stop(view, which)
        finally:
            signal.signal(signal.SIGINT, previous)
            if held:
                held = False
                signal.raise_signal(signal.SIGINT)

    # shortcut: Ctrl-C waits up to REQUEST_TIMEOUT (10 s) for relay-start and for the final stop, upgrade if a user must cancel a hung server sooner
    signal.signal(signal.SIGINT, hold)
    try:
        try:
            token = _relay_start(view, mode, name, address, chosen)["token"]
        finally:
            signal.signal(signal.SIGINT, previous)
            if held:
                held = False
                signal.raise_signal(signal.SIGINT)
        _tell_page(view)
        yield token
    finally:
        stop_while_held(token or chosen)


def _relay_capture(view, address, as_json=False):
    mode = "saml" if view == "saml" else "oauth"
    name = f"auth-relay {view}"
    with _relay_session(view, mode, name, address) as token:
        res = _relay_wait(view, token)
        if res.get("answer") is not None:
            if view == "oauth":
                print(res["answer"], flush=True)
            elif as_json:
                print(json.dumps({"SAMLResponse": res["answer"],
                                  "RelayState": res.get("relay_state", "")}), flush=True)
            else:
                print(res["answer"], flush=True)
            return 0
        if res.get("timed_out"):
            _say(f"no answer arrived in {int(WAIT // 60)} minutes")
        else:
            _say("the sign-in was stopped")
        return 1


def _hook_path():
    from . import SCRIPTS_DIR
    return os.path.join(SCRIPTS_DIR, "auth-relay-browser")


def _relay_run_any():
    with _relay_session("oauth", "run-any", "") as token:
        while True:
            res = _relay_wait("oauth", token)
            if res.get("answer") is not None:
                _relay_reset("oauth", token)
                continue
            if res.get("timed_out"):
                continue
            if not res.get("active"):
                _say("the sign-in was stopped")
                return 1


def _relay_run(command):
    if not command:
        return _relay_run_any()
    tool = command[0]
    if shutil.which(tool) is None:
        _say(f"{tool}: command not found")
        return 127
    name = shlex.join([os.path.basename(tool), *command[1:]])
    with _relay_session("oauth", "run-tool", name) as token:
        base, jupyter_token = client.server("relay-start")
        env = os.environ | {
            "BROWSER": _hook_path(),
            "AUTH_RELAY_URL": f"{base}/jupyterlab-vault-extension/auth/relay-address",
            "AUTH_RELAY_TOKEN": token,
        }
        if jupyter_token:
            env["AUTH_RELAY_AUTHORIZATION"] = f"token {jupyter_token}"
        previous = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, lambda *_: None)  # Ctrl-C belongs to the tool
        try:
            code = subprocess.call(command, env=env)
        finally:
            signal.signal(signal.SIGINT, previous)
        return code if code >= 0 else 128 - code


def cmd_relay_run(a):
    command = a.tool[1:] if a.tool[:1] == ["--"] else a.tool
    return _relay_run(command)


def cmd_relay_saml(a):
    return _relay_capture("saml", a.address, as_json=a.json)


def cmd_relay_oauth(a):
    return _relay_capture("oauth", a.address, as_json=False)


# ---- parsers ----


def _timeout_parent():
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument(
        "--timeout", type=float, default=_cli.CLICK_TIMEOUT, metavar="SECONDS",
        help=f"how long to wait for the vault unlock before exiting 1 (default {_cli.CLICK_TIMEOUT:.0f})",
    )
    return p


def _json_parent():
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--json", action="store_true", help="print JSON on stdout")
    p.add_argument("--caller", metavar="NAME", help="who asks, shown in an unlock notification")
    p.add_argument("--debug", action="store_true", help="report the relay backend on stderr")
    return p


def _saml_address(text):
    try:
        return relay.sign_in_address(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _oauth_address(text):
    try:
        address = relay.sign_in_address(text)
        relay._address(relay.redirect_of(address))
    except ValueError as e:
        raise argparse.ArgumentTypeError(
            f"{e} An OAuth address needs https:// and a redirect_uri.") from None
    return address


def _add_relay_commands(sub):
    p = sub.add_parser(
        "run", help="run a tool that signs in through a localhost address",
        description="Run a tool in this terminal with BROWSER set to the relay hook; without a "
                    "command the relay view stays open until Ctrl-C.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("tool", nargs=argparse.REMAINDER,
                   help="-- and the command, for example -- codex login; without a command "
                        "the page stays open until Ctrl-C")
    p.add_argument("--json", action="store_true", help="accepted for consistency; the tool output is the command's")
    p.set_defaults(func=_relay_command(cmd_relay_run), command="auth relay run")

    p = sub.add_parser(
        "saml", help="open a sign-in address and print the SAMLResponse",
        description="Show a sign-in address and print the SAMLResponse the browser returns.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("address", type=_saml_address)
    p.add_argument("--json", action="store_true", help="print SAMLResponse and RelayState as JSON")
    p.set_defaults(func=_relay_command(cmd_relay_saml), command="auth relay saml")

    p = sub.add_parser(
        "oauth", help="open a sign-in address and print the address it returns to",
        description="Show a sign-in address and print the address the provider returns to.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("address", type=_oauth_address)
    p.add_argument("--json", action="store_true", help="accepted for consistency; oauth prints only the returned address")
    p.set_defaults(func=_relay_command(cmd_relay_oauth), command="auth relay oauth")


def _relay_parser(prog="auth-relay"):
    p = argparse.ArgumentParser(
        prog=prog, description="Bring the answer of a sign-in from the browser into the lab.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = p.add_subparsers(dest="kind", required=True, metavar="COMMAND")
    _add_relay_commands(commands)
    return p


def _add_relay_group(sub):
    p = sub.add_parser(
        "relay", help="the generic SAML and OAuth sign-in relay",
        description="Bring the answer of a sign-in from the browser into the lab.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = p.add_subparsers(dest="kind", required=True, metavar="COMMAND")
    _add_relay_commands(commands)


def _add_bridge_commands(sub, common, debugp, include_serve, error_prefix):
    parents = [common, debugp]

    def add(name, help_=""):
        return sub.add_parser(name, help=help_, description=help_ or None, parents=parents)

    def defaults(p, fn, command, usage_action=None):
        p.set_defaults(func=_counted(fn), command=command,
                       usage_action=command if usage_action is None else usage_action,
                       error_prefix=error_prefix)

    if include_serve:
        p = sub.add_parser("serve", help="kept for compatibility; the bridge server is gone")
        p.add_argument("--port", type=int, default=argparse.SUPPRESS, help="port (ignored)")
        p.set_defaults(command="serve", error_prefix=error_prefix)

    p = add("profiles", "list bridge profiles")
    defaults(p, cmd_profiles, "profiles")

    p = add("candidates", "list config candidates")
    defaults(p, cmd_candidates, "candidates")

    p = add("configure", "add a profile that is not active in the bridge (use set to update an active one)")
    p.add_argument("--profile", required=True)
    p.add_argument("--method", required=True)
    p.add_argument("--setup-link")
    p.add_argument("--group", help="profile group; required")
    p.add_argument("--vault-category", help="category of the profile's secrets in the vault")
    auto = p.add_mutually_exclusive_group()
    auto.add_argument("--auto-renew", dest="auto_renew", action="store_true", default=None,
                      help="enable auto-renew (portal-token only)")
    auto.add_argument("--no-auto-renew", dest="auto_renew", action="store_false", default=None,
                      help="disable auto-renew")
    p.add_argument("--cache", help="on or off: keep this profile's credentials cached")
    for field in CONFIG_FIELDS:
        p.add_argument("--" + field.replace("_", "-"))
    defaults(p, cmd_configure, "configure")

    p = add("set", "update a bridge profile")
    p.add_argument("profile")
    p.add_argument("--method")
    p.add_argument("--setup-link")
    p.add_argument("--auto-renew", help="on or off")
    p.add_argument("--group")
    p.add_argument("--vault-category", help="category of the profile's secrets in the vault; empty clears it")
    p.add_argument("--region", help="AWS region for the profile; empty clears it for static-vault profiles")
    p.add_argument("--cache", help="on or off: keep this profile's credentials cached")
    for field in CONFIG_FIELDS:
        if field != "region":
            p.add_argument("--" + field.replace("_", "-"))
    defaults(p, cmd_set, "set")

    p = add("remove", "remove a profile from the bridge")
    p.add_argument("profile")
    defaults(p, cmd_remove, "remove")

    p = add("rename", "rename a bridge profile")
    p.add_argument("profile")
    p.add_argument("new_name")
    defaults(p, cmd_rename, "rename")

    p = add("cache", "turn a bridge profile's token cache on or off")
    p.add_argument("profile")
    p.add_argument("state", help="on or off")
    defaults(p, cmd_cache, "cache")

    p = add("token", "print a bridge profile's cached secret from the auth route")
    p.add_argument("profile")
    defaults(p, cmd_token, "token")

    p = add("sign-in", "open or print the sign-in URL")
    p.add_argument("profile")
    defaults(p, cmd_sign_in, "sign-in")

    p = add("saml", "submit a SAMLResponse from stdin or a file")
    p.add_argument("profile")
    p.add_argument("--from", dest="source", default="-", metavar="FILE", help="file to read, or - for stdin")
    defaults(p, cmd_saml, "saml")

    p = add("portal", "submit a portal bookmarklet payload or Access keys text")
    p.add_argument("profile")
    p.add_argument("--from", dest="source", default="-", metavar="FILE", help="file to read, or - for stdin")
    defaults(p, cmd_portal, "portal")

    p = add("renew", "renew a bridge portal profile's role credentials now")
    p.add_argument("profile")
    defaults(p, cmd_renew, "renew")

    p = add("logs", "print recent lines from the rotating bridge log")
    p.add_argument("--lines", type=int, default=100, help="number of lines to print (default 100)")
    p.add_argument("--path", action="store_true", help="print only the log path")
    defaults(p, cmd_logs, "logs")

    p = add("usage", "print the local usage counters of the last 30 days")
    defaults(p, cmd_usage, "usage", "")

    p = add("migrate", "move legacy bridge state, cache and logs into the data directory")
    defaults(p, cmd_migrate, "migrate")

    ar = sub.add_parser("auto-renew", help="show or change auto-renew")
    auto_sub = ar.add_subparsers(dest="auto_command", metavar="action", required=True)

    p = auto_sub.add_parser("status", help="show auto-renew status", parents=parents)
    p.add_argument("profile", nargs="?")
    defaults(p, cmd_auto_status, "auto-renew", "auto-renew-status")

    for action, fn, text in (("on", cmd_auto_on, "turn auto-renew on"),
                             ("off", cmd_auto_off, "turn auto-renew off")):
        p = auto_sub.add_parser(action, help=text, parents=parents)
        p.add_argument("profile")
        defaults(p, fn, "auto-renew", "auto-renew-" + action)

    p = auto_sub.add_parser("enable", help="enable auto-renew through an SSO device login", parents=parents)
    p.add_argument("profile")
    defaults(p, cmd_auto_enable, "auto-renew", "auto-renew-enable")

    p = auto_sub.add_parser("disable", help="disable auto-renew and drop the stored refresh token",
                            parents=parents)
    p.add_argument("profile")
    defaults(p, cmd_auto_disable, "auto-renew", "auto-renew-disable")

    p = auto_sub.add_parser("now", help="renew auto-renew profiles now, or one named portal profile",
                            parents=parents)
    p.add_argument("profile", nargs="?")
    defaults(p, cmd_auto_now, "auto-renew", "auto-renew-now")


def add_auth_parser(sub, common, debugp):
    """Attach the `jupyterlab-vault auth` command group."""
    p = sub.add_parser(
        "auth", help="the AWS bridge, generic SAML and OAuth sign-in CLI",
        description=__doc__.strip("\n"),
        epilog="""
examples:
  jupyterlab-vault auth profiles --json
  jupyterlab-vault auth token work
  jupyterlab-vault auth sign-in work
  jupyterlab-vault auth relay run -- codex login
  jupyterlab-vault auth relay saml 'https://idp.example/saml' --json
""".strip("\n"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = p.add_subparsers(dest="auth_command", required=True, metavar="COMMAND")
    _add_bridge_commands(commands, common, debugp, include_serve=False,
                         error_prefix="jupyterlab-vault")
    _add_relay_group(commands)
    return p


def _bridge_parser(prog, include_serve=True):
    p = argparse.ArgumentParser(
        prog=prog, description="AWS Authentication Bridge command line.")
    p.add_argument("--port", type=int, default=None,
                   help="kept for compatibility; the auth routes run inside the Jupyter server")
    commands = p.add_subparsers(dest="command", metavar="COMMAND")
    _add_bridge_commands(commands, _timeout_parent(), _json_parent(), include_serve,
                         error_prefix=prog)
    return p


# ---- entry points ----


def aws_login_bridge_main(argv=None):
    """Console entry point: the old aws-login-bridge commands through the extension auth routes."""
    parser = _bridge_parser("aws-login-bridge")
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 1
    if args.command in (None, "serve"):
        _error_line("aws-login-bridge",
                    "the bridge server is gone - the auth routes run inside the Jupyter server")
        return 1
    try:
        return args.func(args)
    except _cli.Fail as e:
        _error_line("aws-login-bridge", str(e))
        return 1
    except SystemExit as e:
        if isinstance(e.code, int):
            return e.code
        _error_line("aws-login-bridge", str(e))
        return 1
    except Exception as e:
        _error_line("aws-login-bridge", str(e))
        return 1


def azlogin_main(argv=None):
    """Console entry point: the optional Playwright, Textual and Rich azlogin path."""
    from . import azlogin
    if argv is None:
        return azlogin.main()
    previous = sys.argv
    sys.argv = ["azlogin", *argv]
    try:
        return azlogin.main()
    finally:
        sys.argv = previous


def auth_relay_main(argv=None):
    """Console entry point: auth-relay run, saml and oauth."""
    parser = _relay_parser("auth-relay")
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 1
    return args.func(args)
