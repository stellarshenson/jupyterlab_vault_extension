"""The auth routes inside the Jupyter server: guards, shapes, vault, renew and legacy data."""

import json
import stat
import threading
import time
import types
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import tornado.httpclient
from jupyter_server.utils import url_path_join

from .auth_support import (
    ACCOUNT,
    APP_ID,
    PASS,
    ROLE,
    START_URL,
    TENANT,
    auth_env,
    auth_vault,
    data_dir,
    home_dir,
    iso,
    legacy_dir,
    portal_section,
    profile_sections,
    read_json,
    saml_section,
    state_snapshot,
    static_section,
    use_data_dir,
    write_config,
    write_state,
)


def auth_path(jp_base_url, action):
    return url_path_join(jp_base_url, "jupyterlab-vault-extension", "auth", action)


async def call(jp_fetch, action, body=None, method="GET", headers=None, params=None):
    kw = {"method": method, "headers": dict(headers or {})}
    if method != "GET":
        kw["body"] = json.dumps(body if body is not None else {})
        kw["headers"].setdefault("Content-Type", "application/json")
    if params:
        kw["params"] = params
    return await jp_fetch("jupyterlab-vault-extension", "auth", action, **kw)


async def get_json(jp_fetch, action, headers=None, params=None):
    r = await call(jp_fetch, action, method="GET", headers=headers, params=params)
    return json.loads(r.body)


async def post_json(jp_fetch, action, body, headers=None):
    r = await call(jp_fetch, action, body=body, method="POST", headers=headers)
    return json.loads(r.body) if r.body else None


async def fails(jp_fetch, action, body=None, method="POST", headers=None, params=None):
    with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
        await call(jp_fetch, action, body=body, method=method, headers=headers, params=params)
    raw = exc.value.response.body
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        data = {}
    return exc.value.code, data, exc.value.response


async def login_cookie(http_server_client, jp_serverapp, jp_base_url):
    token = jp_serverapp.identity_provider.token
    r = await http_server_client.fetch(
        auth_path(jp_base_url, "profiles"), headers={"Authorization": f"token {token}"})
    assert r.code == 200
    for raw in r.headers.get_list("Set-Cookie"):
        pair = raw.split(";", 1)[0]
        if pair.startswith("username-"):
            return pair
    raise AssertionError(f"no login cookie in {r.headers.get_list('Set-Cookie')}")


def portal_config_and_state(name="portal", **state_fields):
    write_config(profile_sections(portal_section(name)))
    entry = {"token": True, "auto_renew": True, "refresh_token": False, "cache_token": False,
             "sso_region": "eu-north-1", "expires": iso(3600), "issued": iso(-60),
             "start_url": START_URL, "group": "Work"}
    entry.update(state_fields)
    write_state({name: entry})
    return entry


def patch_portal_credentials(monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    creds = {"Version": 1, "AccessKeyId": "AKIA-PORTAL-SENTINEL", "SecretAccessKey": "SK-PORTAL-SENTINEL",
             "SessionToken": "ST-PORTAL-SENTINEL", "Expiration": iso(3600)}
    monkeypatch.setattr(bridge.helper, "role_credentials", lambda *a, **k: dict(creds))
    monkeypatch.setattr(bridge.helper, "store", lambda *a, **k: None)
    monkeypatch.setattr(bridge, "aws", lambda creds, region, *args: {
        "Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/AWSReservedSSO_{ROLE}_abc/session"})
    return creds


def patch_device_login(monkeypatch, pending_first=False, interval=1):
    from jupyterlab_vault_extension.auth import bridge

    bundle = {"refresh_token": "REFRESH-SENTINEL", "client_id": "client-id",
              "client_secret": "CLIENT-SECRET-SENTINEL", "sso_region": "eu-north-1",
              "start_url": START_URL}
    started = []
    polled = []
    pending = {"status": "pending"}
    ok = {"status": "ok", "access_token": "ACCESS-TOKEN-SENTINEL",
          "refresh_token": "REFRESH-SENTINEL", "bundle": json.dumps(bundle)}
    queue = [pending, ok] if pending_first else [ok]

    def start(start_url, sso_region):
        started.append((start_url, sso_region))
        return {"client_id": "client-id", "client_secret": "CLIENT-SECRET-SENTINEL",
                "device_code": "DEVICE-CODE-SENTINEL", "user_code": "ABCD-EFGH",
                "verification_uri": START_URL, "verification_uri_complete": START_URL + "?code=ABCD",
                "interval": interval, "expires_at": iso(600), "sso_region": sso_region,
                "start_url": start_url}

    def poll(pending_state, now=None):
        polled.append(pending_state.get("profile"))
        return queue.pop(0) if len(queue) > 1 else queue[0]

    monkeypatch.setattr(bridge.helper, "start_device_login", start)
    monkeypatch.setattr(bridge.helper, "poll_device_login", poll)
    return started, polled, bundle, ok


def usage_counts():
    path = data_dir() / "usage.json"
    if not path.exists():
        return {}
    data = read_json(path)
    return data["days"][next(iter(data["days"]))]


# --------------------------------------------------------------------------- #
# guards and route prefix
# --------------------------------------------------------------------------- #


async def test_route_prefix_and_session_cookie(jp_fetch, http_server_client, jp_serverapp, jp_base_url):
    # A token-authenticated request and a cookie-authenticated request both reach the route.
    r = await jp_fetch("jupyterlab-vault-extension", "auth", "profiles")
    assert r.code == 200 and json.loads(r.body) == []
    cookie = await login_cookie(http_server_client, jp_serverapp, jp_base_url)
    path = auth_path(jp_base_url, "profiles")
    assert path.endswith("jupyterlab-vault-extension/auth/profiles")
    with_cookie = await http_server_client.fetch(path, headers={"Cookie": cookie})
    assert with_cookie.code == 200 and json.loads(with_cookie.body) == []


async def test_every_auth_route_needs_jupyter_authentication(http_server_client, jp_base_url):
    from jupyterlab_vault_extension.auth import handlers

    for action, methods in handlers.ROUTES.items():
        for method in methods:
            kw = {"method": method}
            if method == "POST":
                kw["body"] = json.dumps({})
                # Matching XSRF headers pass the XSRF check, so only the missing auth can be 403.
                kw["headers"] = {"Cookie": "_xsrf=x", "X-XSRFToken": "x",
                                 "Content-Type": "application/json"}
            with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
                await http_server_client.fetch(auth_path(jp_base_url, action), **kw)
            assert exc.value.code == 403, (action, method)
            assert isinstance(json.loads(exc.value.response.body), dict), (action, method)
    for action in handlers.ROUTES:
        with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
            await http_server_client.fetch(auth_path(jp_base_url, action), method="OPTIONS")
        assert exc.value.code == 403, action
        with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
            await http_server_client.fetch(auth_path(jp_base_url, action), method="HEAD")
        assert exc.value.code == 403, action
    assert not (home_dir() / ".aws" / "config").exists()
    assert not (data_dir() / "aws-login-bridge-state.json").exists()


async def test_xsrf_missing_or_wrong_is_403_without_state_change(
        http_server_client, jp_serverapp, jp_base_url):
    from jupyterlab_vault_extension.auth import handlers

    portal_config_and_state("portal")
    before = state_snapshot()
    cookie = await login_cookie(http_server_client, jp_serverapp, jp_base_url)
    for action, methods in handlers.ROUTES.items():
        if "POST" not in methods:
            continue
        path = auth_path(jp_base_url, action)
        body = json.dumps({})
        with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
            await http_server_client.fetch(path, method="POST", body=body, headers={
                "Cookie": cookie, "Content-Type": "application/json"})
        assert exc.value.code == 403, action
        with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
            await http_server_client.fetch(path, method="POST", body=body, headers={
                "Cookie": f"{cookie}; _xsrf=x", "X-XSRFToken": "wrong-value",
                "Content-Type": "application/json"})
        assert exc.value.code == 403, action
    assert state_snapshot() == before

    # Cookie auth with the matching _xsrf cookie and header passes and changes state.
    ok = await http_server_client.fetch(
        auth_path(jp_base_url, "group-colour"), method="POST",
        body=json.dumps({"group": "Team", "colour": "mint"}),
        headers={"Cookie": f"{cookie}; _xsrf=x", "X-XSRFToken": "x",
                 "Content-Type": "application/json"})
    assert ok.code == 200
    assert json.loads(ok.body)["colours"] == {"team": "mint"}


async def test_post_content_type_guard_is_403_without_state_change(jp_fetch):
    from jupyterlab_vault_extension.auth import handlers

    portal_config_and_state("portal")
    before = state_snapshot()
    bad_types = ({"Content-Type": "text/plain"},
                 {"Content-Type": "application/x-www-form-urlencoded"}, None)
    for action, methods in handlers.ROUTES.items():
        if "POST" not in methods:
            continue
        for headers in bad_types:
            kw = {"method": "POST", "body": json.dumps({})}
            if headers is not None:
                kw["headers"] = headers
            with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
                await jp_fetch("jupyterlab-vault-extension", "auth", action, **kw)
            assert exc.value.code == 403, (action, headers)
    assert state_snapshot() == before

    # A JSON media type with a charset parameter still passes; token auth needs no XSRF header.
    r = await jp_fetch("jupyterlab-vault-extension", "auth", "group-colour", method="POST",
                       body=json.dumps({"group": "Team", "colour": "sky"}),
                       headers={"Content-Type": "application/json; charset=utf-8"})
    assert r.code == 200 and json.loads(r.body)["colours"] == {"team": "sky"}


async def test_token_route_requires_the_bridge_header(jp_fetch):
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("portal")
    token = "PORTAL-TOKEN-CACHED-SENTINEL"
    bridge.TOKENS["portal"] = (token, "eu-north-1")
    for value in (None, "", "0", "2", "true", "1 1"):
        headers = {} if value is None else {"X-AWS-Bridge-Token": value}
        code, data, resp = await fails(jp_fetch, "token", method="GET", headers=headers,
                                       params={"profile": "portal"})
        assert code == 403 and data == {"error": "forbidden"}, value
        assert token not in resp.body.decode()

    expected = next(p for p in bridge.profiles() if p["name"] == "portal")["expires"]
    ok = await jp_fetch("jupyterlab-vault-extension", "auth", "token",
                        params={"profile": "portal"}, headers={"X-AWS-Bridge-Token": "1"})
    assert ok.code == 200
    data = json.loads(ok.body)
    assert data == {"profile": "portal", "kind": "portal-token", "token": token,
                    "sso_region": "eu-north-1", "expires": expected}
    assert token not in json.dumps(bridge.profiles())

    code, data, _ = await fails(jp_fetch, "token", method="GET",
                                headers={"X-AWS-Bridge-Token": "1"}, params={"profile": "nope"})
    assert code == 400 and token not in data.get("error", "")
    log_text = Path(bridge._log_path()).read_text()
    assert token not in log_text
    assert "profile=" not in log_text


async def test_only_the_page_answer_lets_its_inline_script_and_style_run(
        jp_fetch, jp_serverapp, monkeypatch):
    async def policy(action):
        return (await call(jp_fetch, action)).headers["Content-Security-Policy"]

    blocks_all = "default-src 'none'"
    page = await policy("page")
    assert blocks_all not in page and "frame-ancestors 'self'" in page
    for action in ("profiles", "favicon"):
        assert blocks_all in await policy(action), action

    configured = "frame-ancestors 'self' https://hub.example.com"
    monkeypatch.setitem(jp_serverapp.web_app.settings, "headers",
                        {"Content-Security-Policy": configured})
    assert await policy("page") == configured
    assert blocks_all in await policy("profiles")


async def test_auth_routes_run_blocking_work_in_a_worker_thread(jp_fetch, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    seen = []
    monkeypatch.setattr(bridge, "profiles", lambda: seen.append(threading.get_ident()) or [])
    await jp_fetch("jupyterlab-vault-extension", "auth", "profiles")
    assert seen and seen[0] != threading.get_ident()


# --------------------------------------------------------------------------- #
# profile model and methods
# --------------------------------------------------------------------------- #


async def test_profiles_route_reports_fields_and_four_methods(jp_fetch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(
        portal_section("portal-1", start_url=START_URL + "?tab=accounts#frag"),
        saml_section("saml-passkey"), saml_section("saml-azlogin"),
        static_section("static-1", service="static/svc",
                       credential_process=f"{bridge.vault_cp()} static/svc")))
    write_state({
        "portal-1": {"token": True, "auto_renew": True, "expires": "2099-06-01T10:00:00",
                     "issued": "2026-01-01T00:00:00", "cache_token": True,
                     "refresh_token": True, "group": "Ops", "setup_link": ""},
        "saml-passkey": {"method": "saml-passkey", "expires": "2099-06-01T10:00:00",
                         "issued": "2026-01-01T00:00:00", "group": "Ops"},
        "saml-azlogin": {"method": "saml-azlogin", "expires": "2099-06-01T10:00:00",
                         "issued": "2026-01-01T00:00:00", "group": "Ops"},
        "static-1": {"added": True, "method": "static-vault", "group": "Ops"},
    })
    ps = await get_json(jp_fetch, "profiles")
    by = {p["name"]: p for p in ps}
    assert set(by) == {"portal-1", "saml-passkey", "saml-azlogin", "static-1"}
    assert [by[name]["method"] for name in ("portal-1", "saml-passkey", "saml-azlogin", "static-1")] == [
        "portal-token", "saml-passkey", "saml-azlogin", "static-vault"]
    assert [by[name]["kind"] for name in ("portal-1", "saml-passkey", "saml-azlogin", "static-1")] == [
        "portal", "saml", "saml", "static"]

    portal = by["portal-1"]
    for field in ("name", "kind", "method", "group", "region", "expires", "issued",
                  "auto_renew", "cache_token", "token_cached", "vault_synced", "refresh_token",
                  "setup_link", "start_url"):
        assert field in portal, field
    assert portal["expires"].endswith("+00:00") and portal["issued"].endswith("+00:00")
    assert portal["start_url"] == START_URL and portal["setup_link"] == START_URL
    assert portal["group"] == "Ops" and portal["region"] == "eu-north-1"
    assert portal["auto_renew"] is True and portal["cache_token"] is True
    assert portal["token_cached"] is False and portal["vault_synced"] is True
    assert portal["refresh_token"] is True
    for name in ("saml-passkey", "saml-azlogin", "static-1"):
        for field in ("name", "kind", "method", "group", "region", "expires", "issued",
                      "auto_renew", "cache_token", "token_cached", "vault_synced",
                      "refresh_token", "setup_link", "start_url"):
            assert field in by[name], (name, field)


async def test_vault_categories_route_uses_vault_service(jp_fetch, auth_vault):
    auth_vault.add("ops/a", {"password": "x", "category": "Ops"})
    auth_vault.add("dev/b", {"password": "y", "category": "Dev"})
    data = await get_json(jp_fetch, "vault-categories")
    assert data == {"categories": ["Dev", "Ops"]}
    auth_vault.lock()
    assert await get_json(jp_fetch, "vault-categories") == {"categories": []}


# --------------------------------------------------------------------------- #
# vault entries and locked vault
# --------------------------------------------------------------------------- #


async def test_portal_sign_in_auto_renew_and_static_read_write_vault_entries(
        jp_fetch, auth_vault, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(
        portal_section("portal"),
        static_section("static", service="static/svc",
                       credential_process=f"{bridge.vault_cp()} static/svc")))
    write_state({"static": {"added": True, "method": "static-vault", "group": "Ops"}})
    auth_vault.add("aws/static/svc", {"username": "AKIA-STATIC", "password": "STATIC-SECRET"})
    patch_portal_credentials(monkeypatch)
    started, polled, bundle, ok = patch_device_login(monkeypatch)

    token = "PORTAL-TOKEN-VAULT-SENTINEL"
    signed = await post_json(jp_fetch, "portal", {
        "profile": "portal",
        "payload": {"token": token, "sso_region": "eu-north-1", "start_url": START_URL}})
    assert signed["profile"] == "portal" and signed["token"] is True
    assert signed["role"] == f"AWSReservedSSO_{ROLE}_abc"
    names = {e["name"] for e in auth_vault.list_entries()}
    assert {"aws-session/portal", "aws-session-token/portal", "aws-sso-token/portal"} <= names
    assert bridge.vault_token("portal") == (token, "eu-north-1")

    # Auto-renew approval adds the refresh bundle entry.
    monkeypatch.setattr(bridge.helper, "poll_device_login",
                        lambda pending_state, now=None: dict(ok))
    started_now = await post_json(jp_fetch, "portal-device", {"profile": "portal"})
    assert started_now["profile"] == "portal" and started_now["user_code"] == "ABCD-EFGH"
    done = await get_json(jp_fetch, "portal-device", params={"profile": "portal"})
    assert done["status"] == "done"
    assert bridge.vault_refresh("portal") == json.dumps(bundle)
    state = bridge.read_state()["portal"]
    assert state["auto_renew"] is True and state["refresh_token"] is True
    names = {e["name"] for e in auth_vault.list_entries()}
    assert names == {"aws-session/portal", "aws-session-token/portal", "aws-sso-token/portal",
                     "aws-sso-refresh/portal", "aws/static/svc"}

    # Static vault key read through VaultService via the settings route and /token.
    assert await post_json(jp_fetch, "settings", {"profile": "static", "cache_token": True}) == {
        "profile": "static", "cache_token": True}
    by = {p["name"]: p for p in await get_json(jp_fetch, "profiles")}
    assert by["static"]["token_cached"] is True and by["static"]["vault_synced"] is True
    payload = await get_json(jp_fetch, "token", headers={"X-AWS-Bridge-Token": "1"},
                             params={"profile": "static"})
    assert payload == {"profile": "static", "kind": "static", "credentials": {
        "Version": 1, "AccessKeyId": "AKIA-STATIC", "SecretAccessKey": "STATIC-SECRET"}}


async def test_locked_vault_sign_in_raises_unlock_and_completes_after_press(
        jp_fetch, auth_vault, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import client

    write_config(profile_sections(saml_section("saml")))
    write_state({"saml": {"group": "Ops"}})
    auth_vault.lock()
    creds = {"Version": 1, "AccessKeyId": "AKIA-LOCK", "SecretAccessKey": "SK-LOCK",
             "SessionToken": "ST-LOCK", "Expiration": iso(3600)}
    monkeypatch.setattr(bridge.az, "parse_role", lambda saml, want: (
        f"arn:aws:iam::{ACCOUNT}:role/Role", "principal"))
    monkeypatch.setattr(bridge.az, "assume_role", lambda *args: dict(creds))
    raised = []

    def browser_step(command, args, label, message, timeout, poll=None):
        raised.append(command)
        assert auth_vault.status()["unlocked"] is False
        auth_vault.unlock_recovery(PASS)

    monkeypatch.setattr(client, "browser_step", browser_step)
    result = await post_json(jp_fetch, "saml", {"profile": "saml", "saml": "SAMLResponse-X"})
    assert result["profile"] == "saml" and result["role"] == f"arn:aws:iam::{ACCOUNT}:role/Role"
    assert raised == [client.UNLOCK_COMMAND]
    assert auth_vault.status()["unlocked"] is True
    names = {e["name"] for e in auth_vault.list_entries()}
    assert {"aws-session/saml", "aws-session-token/saml"} <= names


# --------------------------------------------------------------------------- #
# auto-renew, cache and verification
# --------------------------------------------------------------------------- #


async def test_auto_renew_approval_route_polls_and_stores_refresh_bundle(
        jp_fetch, auth_vault, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("portal", token=True, auto_renew=False, refresh_token=False)
    patch_portal_credentials(monkeypatch)
    started, polled, bundle, ok = patch_device_login(monkeypatch, pending_first=True, interval=0)
    started_now = await post_json(jp_fetch, "portal-device", {"profile": "portal"})
    assert started_now["profile"] == "portal"
    assert started_now["url"] == START_URL + "?code=ABCD" and started_now["user_code"] == "ABCD-EFGH"
    assert started_now["expires_in"] > 0
    assert started == [(START_URL, "eu-north-1")]

    assert await get_json(jp_fetch, "portal-device", params={"profile": "portal"}) == {
        "status": "pending"}
    done = await get_json(jp_fetch, "portal-device", params={"profile": "portal"})
    assert done["status"] == "done" and done["profile"] == "portal"
    assert len(polled) == 2
    state = bridge.read_state()["portal"]
    assert state["auto_renew"] is True and state["refresh_token"] is True
    assert bridge.vault_refresh("portal") == json.dumps(bundle)


async def test_auto_renew_off_route_clears_state_and_deletes_bundle(jp_fetch, auth_vault):
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("portal", token=True, auto_renew=True, refresh_token=True)
    auth_vault.add("aws-sso-refresh/portal", {"password": "BUNDLE-ONE"})
    result = await post_json(jp_fetch, "portal-device", {"profile": "portal", "disable": True})
    assert result == {"profile": "portal", "refresh_token": False, "disabled": True}
    state = bridge.read_state()["portal"]
    assert state["auto_renew"] is False and state["refresh_token"] is False
    assert state["refresh_delete_pending"] is False
    assert "aws-sso-refresh/portal" not in {e["name"] for e in auth_vault.list_entries()}

    # A locked vault keeps the queued delete; the renewal tick retries it once unlocked.
    auth_vault.add("aws-sso-refresh/portal", {"password": "BUNDLE-TWO"})
    bridge.save_state("portal", {**bridge.read_state()["portal"], "auto_renew": True,
                                 "refresh_token": True, "expires": iso(3600)})
    auth_vault.lock()
    assert await post_json(jp_fetch, "portal-device", {"profile": "portal", "disable": True}) == {
        "profile": "portal", "refresh_token": False, "disabled": True}
    assert bridge.read_state()["portal"]["refresh_delete_pending"] is True
    assert auth_vault.status()["unlocked"] is False
    auth_vault.unlock_recovery(PASS)
    assert "aws-sso-refresh/portal" in {e["name"] for e in auth_vault.list_entries()}
    bridge.retry_pending_refresh_deletes()
    assert bridge.read_state()["portal"]["refresh_delete_pending"] is False
    assert "aws-sso-refresh/portal" not in {e["name"] for e in auth_vault.list_entries()}


async def test_token_cache_route_persists_and_restores_across_restart(jp_fetch, auth_vault, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(
        portal_section("portal"), saml_section("saml"),
        static_section("static", service="static/svc",
                       credential_process=f"{bridge.vault_cp()} static/svc")))
    write_state({
        "portal": {"token": True, "auto_renew": False, "expires": iso(7200), "issued": iso(-60),
                   "sso_region": "eu-north-1", "start_url": START_URL, "cache_token": False},
        "saml": {"method": "saml-passkey", "expires": iso(7200), "issued": iso(-60),
                 "cache_token": False},
        "static": {"added": True, "method": "static-vault", "cache_token": False},
    })
    auth_vault.add("aws-sso-token/portal", {
        "password": "PORTAL-TOKEN-CACHE", "notes": {"obtained": iso(-60),
                                                     "sso_region": "eu-north-1",
                                                     "start_url": START_URL}})
    auth_vault.add("aws-session/saml", {
        "username": "AKIA-SAML-CACHE", "password": "SK-SAML-CACHE",
        "notes": {"expires": iso(7200)}})
    auth_vault.add("aws-session-token/saml", {
        "password": "ST-SAML-CACHE", "notes": {"expires": iso(7200)}})
    auth_vault.add("aws/static/svc", {"username": "AKIA-STATIC", "password": "STATIC-SECRET"})

    for profile in ("portal", "saml", "static"):
        assert await post_json(jp_fetch, "settings", {"profile": profile, "cache_token": True}) == {
            "profile": profile, "cache_token": True}
    by = {p["name"]: p for p in await get_json(jp_fetch, "profiles")}
    for profile in ("portal", "saml", "static"):
        assert by[profile]["token_cached"] is True and by[profile]["vault_synced"] is True, profile
    cache_path = data_dir() / "cache.json"
    assert cache_path.stat().st_mode & 0o777 == 0o600
    cache_text = cache_path.read_text()
    cache = json.loads(cache_text)
    assert set(cache) == {"portal", "saml"}
    assert "static" not in cache and "AKIA-STATIC" not in cache_text and "STATIC-SECRET" not in cache_text

    # A fresh module memory loads the file; static keys never come back from disk.
    for cache_map in (bridge.TOKENS, bridge.SESSIONS, bridge.STATIC_KEYS):
        cache_map.clear()
    bridge.load_cached_secrets()
    assert bridge.TOKENS["portal"] == ("PORTAL-TOKEN-CACHE", "eu-north-1")
    assert bridge.SESSIONS["saml"]["AccessKeyId"] == "AKIA-SAML-CACHE"
    assert "static" not in bridge.STATIC_KEYS
    by = {p["name"]: p for p in await get_json(jp_fetch, "profiles")}
    assert by["portal"]["token_cached"] is True and by["portal"]["vault_synced"] is True
    assert by["saml"]["token_cached"] is True and by["saml"]["vault_synced"] is True
    assert by["static"]["token_cached"] is False
    payload = await get_json(jp_fetch, "token", headers={"X-AWS-Bridge-Token": "1"},
                             params={"profile": "portal"})
    assert payload["token"] == "PORTAL-TOKEN-CACHE"


async def test_account_and_role_check_refuses_and_names_only_the_role(jp_fetch, auth_vault, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("portal", token=False, auto_renew=False)
    creds = {"Version": 1, "AccessKeyId": "AKIA-VERIFY", "SecretAccessKey": "SK-VERIFY",
             "SessionToken": "ST-VERIFY", "Expiration": iso(3600)}
    monkeypatch.setattr(bridge.helper, "role_credentials", lambda *a, **k: dict(creds))
    arn = "arn:aws:sts::999999999999:assumed-role/AWSReservedSSO_OtherRole_abc/session.user@example.test"
    monkeypatch.setattr(bridge, "aws", lambda creds, region, *args: {
        "Account": "999999999999", "Arn": arn})
    code, data, _ = await fails(jp_fetch, "portal", {
        "profile": "portal", "payload": {"token": "TOKEN", "sso_region": "eu-north-1"}})
    assert code == 400
    error = data["error"]
    assert "AWSReservedSSO_OtherRole_abc" in error
    assert "arn:aws:sts" not in error and "assumed-role" not in error and "session.user" not in error
    assert auth_vault.list_entries() == []

    monkeypatch.setattr(bridge, "aws", lambda creds, region, *args: {
        "Account": ACCOUNT, "Arn": "arn:aws:sts::100000000004:assumed-role/NotTheRole/session"})
    code, data, _ = await fails(jp_fetch, "portal", {
        "profile": "portal", "payload": {"token": "TOKEN", "sso_region": "eu-north-1"}})
    assert code == 400 and "NotTheRole" in data["error"] and "arn:aws:sts" not in data["error"]
    assert auth_vault.list_entries() == []


# --------------------------------------------------------------------------- #
# group colours, config and credential helpers
# --------------------------------------------------------------------------- #


async def test_group_colours_route_persists_reserved_state_key(jp_fetch):
    from jupyterlab_vault_extension.auth import bridge

    assert bridge.GROUP_COLOURS == ("rose", "peach", "lemon", "mint", "sky", "lavender")
    write_state({"keep": {"group": "Team", "custom": "kept"}})
    for colour in bridge.GROUP_COLOURS:
        got = await post_json(jp_fetch, "group-colour", {"group": "Team", "colour": colour})
        assert got == {"group": "team", "colour": colour, "colours": {"team": colour}}
        assert await get_json(jp_fetch, "group-colours") == {"colours": {"team": colour}}
        state = bridge.read_state()
        assert state["__group_colours__"] == {"team": colour}
        assert state["keep"] == {"group": "Team", "custom": "kept"}
    for clear in (None, "", "default"):
        await post_json(jp_fetch, "group-colour", {"group": "Team", "colour": "mint"})
        got = await post_json(jp_fetch, "group-colour", {"group": "Team", "colour": clear})
        assert got["colour"] is None and got["colours"] == {}
        assert "__group_colours__" not in bridge.read_state()
    code, data, _ = await fails(jp_fetch, "group-colour", {"group": "Team", "colour": "gold"})
    assert code == 400 and "error" in data
    code, data, _ = await fails(jp_fetch, "group-colour", {"group": "", "colour": "mint"})
    assert code == 400 and data["error"] == "group is required"
    assert stat.S_IMODE((data_dir() / "aws-login-bridge-state.json").stat().st_mode) == 0o600


async def test_configure_and_config_save_credential_helpers(jp_fetch):
    from jupyterlab_vault_extension.auth import bridge

    saml = await post_json(jp_fetch, "configure", {
        "profile": "saml-one", "method": "saml-passkey", "group": "Ops",
        "region": "eu-north-1", "azure_tenant_id": TENANT, "azure_app_id_uri": APP_ID,
        "azure_default_role_arn": f"arn:aws:iam::{ACCOUNT}:role/{ROLE}", "setup_link": ""})
    assert saml["name"] == "saml-one" and saml["kind"] == "saml"
    static = await post_json(jp_fetch, "configure", {
        "profile": "static-one", "method": "static-vault", "group": "Ops",
        "region": "eu-north-1", "vault_service": "svc/one"})
    assert static["name"] == "static-one" and static["kind"] == "static"
    config_text = (home_dir() / ".aws" / "config").read_text()
    assert f"credential_process = {bridge.session_cp()} saml-one" in config_text
    assert f"credential_process = {bridge.vault_cp()} svc/one" in config_text
    assert Path(bridge.session_cp()).is_file() and Path(bridge.vault_cp()).is_file()

    saved = await post_json(jp_fetch, "config", {
        "profile": "saml-one", "method": "saml-azlogin",
        "setup_link": "https://example.test/signin", "auto_renew": False,
        "group": "Team", "region": "eu-west-1", "vault_category": "infra"})
    assert saved["method"] == "saml-azlogin" and saved["group"] == "Team"
    assert saved["region"] == "eu-west-1" and saved["vault_category"] == "infra"
    config_text = (home_dir() / ".aws" / "config").read_text()
    assert "region = eu-west-1" in config_text
    assert f"credential_process = {bridge.session_cp()} saml-one" in config_text


async def test_config_candidates_omits_removed_duration_and_remember_keys(jp_fetch):
    write_config(profile_sections(
        f"[profile legacy-cand]\nregion = eu-north-1\nazure_tenant_id = {TENANT}\n"
        f"azure_app_id_uri = {APP_ID}\n"
        f"azure_default_role_arn = arn:aws:iam::{ACCOUNT}:role/{ROLE}\n"
        "azure_default_duration_hours = 12\nazure_default_remember_me = true"))
    write_state({"legacy-cand": {"excluded": True}})
    candidates = await get_json(jp_fetch, "config-candidates")
    cand = next(c for c in candidates["profiles"] if c["name"] == "legacy-cand")
    assert "azure_default_duration_hours" not in cand
    assert "azure_default_remember_me" not in cand
    assert cand["azure_tenant_id"] == TENANT and cand["azure_app_id_uri"] == APP_ID
    assert cand["azure_default_role_arn"] == f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"


async def test_profiles_issued_fallback_is_one_hour_not_the_legacy_duration_key(jp_fetch):
    write_config(profile_sections(
        f"[profile saml-issued]\nregion = eu-north-1\nazure_tenant_id = {TENANT}\n"
        f"azure_app_id_uri = {APP_ID}\n"
        f"azure_default_role_arn = arn:aws:iam::{ACCOUNT}:role/{ROLE}\n"
        "azure_default_duration_hours = 12"))
    write_state({"saml-issued": {"method": "saml-passkey", "group": "Ops",
                                 "expires": "2099-06-01T10:00:00"}})
    by = {p["name"]: p for p in await get_json(jp_fetch, "profiles")}
    assert by["saml-issued"]["issued"] == "2099-06-01T09:00:00+00:00"


async def test_configure_ignores_and_save_drops_legacy_duration_and_remember_keys(jp_fetch):
    configured = await post_json(jp_fetch, "configure", {
        "profile": "saml-new", "method": "saml-passkey", "group": "Ops",
        "region": "eu-north-1", "azure_tenant_id": TENANT, "azure_app_id_uri": APP_ID,
        "azure_default_role_arn": f"arn:aws:iam::{ACCOUNT}:role/{ROLE}",
        "azure_default_duration_hours": "12", "azure_default_remember_me": "true"})
    assert configured["name"] == "saml-new"
    config_path = home_dir() / ".aws" / "config"
    text = config_path.read_text()
    assert "azure_default_duration_hours" not in text
    assert "azure_default_remember_me" not in text

    # A legacy section carries both keys, a comment and an unrelated section; saving
    # updates the region and drops only the two legacy lines, keeping the rest and mode.
    text = text.replace(
        f"azure_default_role_arn = arn:aws:iam::{ACCOUNT}:role/{ROLE}\n",
        f"azure_default_role_arn = arn:aws:iam::{ACCOUNT}:role/{ROLE}\n"
        "azure_default_duration_hours = 12\nazure_default_remember_me = true\n# kept comment\n", 1)
    text += "\n[profile other]\nregion = eu-west-1\n"
    config_path.write_text(text)
    config_path.chmod(0o640)

    # A group-only save (no region to write) still rewrites the section and drops the
    # legacy keys, keeping the region, comment, other section and mode.
    grouped = await post_json(jp_fetch, "config", {
        "profile": "saml-new", "method": "saml-passkey", "setup_link": "",
        "group": "NewGroup"})
    assert grouped["group"] == "NewGroup"
    text = config_path.read_text()
    assert "azure_default_duration_hours" not in text
    assert "azure_default_remember_me" not in text
    assert "# kept comment" in text
    assert "region = eu-north-1" in text
    assert "azure_tenant_id = " in text and "azure_default_role_arn = " in text
    assert "[profile other]" in text
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o640

    # Re-inject the legacy lines so the region-changing save path drops them too.
    text = text.replace(
        f"azure_default_role_arn = arn:aws:iam::{ACCOUNT}:role/{ROLE}\n",
        f"azure_default_role_arn = arn:aws:iam::{ACCOUNT}:role/{ROLE}\n"
        "azure_default_duration_hours = 12\nazure_default_remember_me = true\n", 1)
    config_path.write_text(text)

    saved = await post_json(jp_fetch, "config", {
        "profile": "saml-new", "method": "saml-passkey", "setup_link": "",
        "group": "Ops", "region": "eu-west-1"})
    assert saved["region"] == "eu-west-1"
    text = config_path.read_text()
    assert "azure_default_duration_hours" not in text
    assert "azure_default_remember_me" not in text
    assert "# kept comment" in text
    assert "azure_tenant_id = " in text and "azure_default_role_arn = " in text
    assert "region = eu-west-1" in text and "[profile other]" in text
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o640


def test_azlogin_assume_role_requests_maximum_duration_and_steps_down(monkeypatch):
    from jupyterlab_vault_extension.auth import azlogin

    calls, logs, saml_paths = [], [], []

    def fake_run(cmd, **kwargs):
        assert kwargs == {"capture_output": True, "text": True}
        dur = int(cmd[cmd.index("--duration-seconds") + 1])
        path = Path(cmd[cmd.index("--saml-assertion") + 1].removeprefix("file://"))
        assert path.is_file() and stat.S_IMODE(path.stat().st_mode) == 0o600
        calls.append(cmd)
        saml_paths.append(path)
        if dur <= 7200:
            creds = {"Version": 1, "AccessKeyId": f"AKIA-{dur}", "SecretAccessKey": f"SK-{dur}",
                     "SessionToken": f"ST-{dur}", "Expiration": "2099-01-01T00:00:00Z"}
            return types.SimpleNamespace(returncode=0, stdout=json.dumps({"Credentials": creds}),
                                         stderr="")
        return types.SimpleNamespace(
            returncode=255, stdout="",
            stderr="An error occurred (ValidationError): DurationSeconds exceeds MaxSessionDuration")

    monkeypatch.setattr(azlogin.subprocess, "run", fake_run)
    creds = azlogin.assume_role("arn:aws:iam::1:role/R", "arn:aws:iam::1:saml-provider/P",
                                "U0FNTFJB", "eu-north-1", logs.append)
    durations = [int(c[c.index("--duration-seconds") + 1]) for c in calls]
    assert durations[0] == 43200
    assert len(calls) <= 5
    assert set(durations) == {43200, 21600, 10800, 3600, 7200}
    assert durations[-1] == 7200
    assert creds["AccessKeyId"] == "AKIA-7200"
    first = calls[0]
    assert "--no-sign-request" in first
    assert first[first.index("--region") + 1] == "eu-north-1"
    assert any("43200" in line for line in logs)
    assert all(not path.exists() for path in saml_paths)


def test_azlogin_assume_role_stops_at_once_on_a_non_duration_error(monkeypatch):
    from jupyterlab_vault_extension.auth import azlogin

    calls, saml_paths = [], []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        saml_paths.append(Path(cmd[cmd.index("--saml-assertion") + 1].removeprefix("file://")))
        return types.SimpleNamespace(
            returncode=255, stdout="",
            stderr="An error occurred (AccessDenied): not authorized")

    monkeypatch.setattr(azlogin.subprocess, "run", fake_run)
    with pytest.raises(SystemExit) as exc:
        azlogin.assume_role("arn:aws:iam::1:role/R", "arn:aws:iam::1:saml-provider/P",
                            "U0FNTFJB", "eu-north-1", lambda msg: None)
    assert "AccessDenied" in str(exc.value)
    assert len(calls) == 1
    assert calls[0][calls[0].index("--duration-seconds") + 1] == "43200"
    assert all(not path.exists() for path in saml_paths)


async def test_rename_and_remove_routes_update_config_and_state(jp_fetch):
    await post_json(jp_fetch, "configure", {
        "profile": "static-one", "method": "static-vault", "group": "Ops",
        "region": "eu-north-1", "vault_service": "svc/one"})
    renamed = await post_json(jp_fetch, "rename", {"profile": "static-one", "name": "static-two"})
    assert renamed["name"] == "static-two"
    assert "[profile static-two]" in (home_dir() / ".aws" / "config").read_text()
    assert "static-one" not in (home_dir() / ".aws" / "config").read_text()
    names = {p["name"] for p in await get_json(jp_fetch, "profiles")}
    assert names == {"static-two"}

    removed = await post_json(jp_fetch, "remove", {"profile": "static-two"})
    assert removed == {"removed": "static-two"}
    from jupyterlab_vault_extension.auth import bridge

    assert bridge.read_state()["static-two"] == {"excluded": True}
    assert "[profile static-two]" in (home_dir() / ".aws" / "config").read_text()
    assert await get_json(jp_fetch, "profiles") == []
    candidates = await get_json(jp_fetch, "config-candidates")
    assert [c["name"] for c in candidates["profiles"]] == ["static-two"]


@pytest.mark.parametrize("answer", ["saml", "portal", "device", "renew", "renew-now"])
def test_rename_waits_for_an_answer_that_is_being_checked(auth_vault, monkeypatch, answer):
    """DEF-AUTHUI-179-RENAME-ANSWER: the answer is stored first, then everything moves to the new name."""
    from jupyterlab_vault_extension.auth import bridge

    old, cached = "work", bridge.SESSIONS if answer == "saml" else bridge.TOKENS
    write_config(profile_sections(saml_section(old) if answer == "saml" else portal_section(old),
                                  static_section("other")))
    write_state({old: {"token": answer != "saml", "auto_renew": True, "cache_token": True, "expires": iso(60),
                       "sso_region": "eu-north-1", "start_url": START_URL},
                 "other": {"added": True, "method": "static-vault"}})
    auth_vault.add(f"aws-sso-token/{old}", {"password": "TOKEN", "notes": {"sso_region": "eu-north-1"}})
    creds = patch_portal_credentials(monkeypatch)
    renames, finished_early = [], []

    def hold(*args):  # the answer is open here: the network has not answered
        if not renames:
            for name, new, wait in ((old, "work-two", 1), ("other", "other-two", 30)):
                renames.append(threading.Thread(target=bridge.rename, args=(name, new), daemon=True))
                renames[-1].start()
                renames[-1].join(wait)
            finished_early.extend(not thread.is_alive() for thread in renames)
        return dict(creds)

    if answer == "saml":
        monkeypatch.setattr(bridge.az, "parse_role", lambda saml, want: ("role", "principal"))
        monkeypatch.setattr(bridge.az, "assume_role", hold)
    else:
        monkeypatch.setattr(bridge.helper, "role_credentials", hold)

    if answer == "saml":
        bridge.login(old, "SAMLResponse-X")
    elif answer == "portal":
        bridge.portal_login(old, {"token": "TOKEN", "sso_region": "eu-north-1", "start_url": START_URL})
    elif answer == "device":
        patch_device_login(monkeypatch)
        bridge.portal_device_start(old)
        assert bridge.portal_device_status(old)["status"] == "done"
    elif answer == "renew":  # as the 60 s loop calls it
        bridge.renew(old, bridge.read_state()[old])
    else:
        bridge.renew_now(old)
    for thread in renames:
        thread.join(30)

    state = bridge.read_state()
    vault_names = {e["name"] for e in auth_vault.list_entries()}
    assert {"early": finished_early, "state": set(state), "old in vault": {n for n in vault_names if n.endswith("/" + old)},
            "old in cache": old in cached} == {
        "early": [False, True], "state": {"work-two", "other-two"}, "old in vault": set(), "old in cache": False}
    assert state["work-two"]["expires"] == creds["Expiration"]
    assert {"aws-session/work-two", "aws-session-token/work-two", "aws-sso-token/work-two"} <= vault_names
    bridge.fill_cache("work-two")
    assert "work-two" in cached
    assert bridge.rename("work-two", old)["name"] == old


def test_a_request_that_waited_for_the_rename_is_refused_under_the_old_name(auth_vault, monkeypatch):
    """DEF-AUTHUI-179-RENAME-ANSWER: the name is checked after the wait, before any unlock request."""
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("portal")
    last = bridge.read_state()["portal"]
    unlocks, errors = [], []
    monkeypatch.setattr(bridge, "_unlock_vault", lambda profile: unlocks.append(profile))
    write_section = bridge._rename_config_section

    def renew_now():
        try:
            bridge.renew_now("portal")
        except ValueError as e:
            errors.append(str(e))

    waiting = threading.Thread(target=renew_now, daemon=True)

    def hold(*args):
        auth_vault.lock()  # the rename has read the vault, which holds no entry of the profile
        waiting.start()
        waiting.join(1)
        assert waiting.is_alive()
        write_section(*args)

    monkeypatch.setattr(bridge, "_rename_config_section", hold)
    bridge.rename("portal", "renamed")
    waiting.join(30)
    assert errors == ["profile 'portal' is not a bridge profile"]
    with pytest.raises(SystemExit, match="profile 'portal' not found"):
        bridge.renew("portal", last)
    assert unlocks == [] and bridge.RENEWAL == {} and set(bridge.read_state()) == {"renamed"}


def in_thread(call, *args):
    """Run call in a thread; the thread and the list that gets its result or its error text."""
    ended = []

    def run():
        try:
            ended.append(call(*args))
        except (Exception, SystemExit) as e:
            ended.append(str(e))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, ended


@pytest.fixture(params=["tick", "renew-now", "device"])
def waiting_renewal(request, auth_vault, monkeypatch):
    """A renewal of the profile work that waits for the owner to unlock the vault, started in each of the three ways."""
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import Vault

    portal_config_and_state("work", cache_token=True, expires=iso(60))
    auth_vault.add("aws-sso-token/work", {"password": "TOKEN", "notes": {"sso_region": "eu-north-1"}})
    bridge.cache_token("work", "TOKEN", "eu-north-1")
    creds = patch_portal_credentials(monkeypatch)
    stored, unlocks, asked, owner = [], [], threading.Event(), threading.Event()

    def unlock(vault):
        if auth_vault.status()["unlocked"]:  # as the client: an open vault answers at once
            return
        unlocks.append(vault)
        asked.set()
        owner.wait(60)
        auth_vault.unlock_recovery(PASS)

    def store(profile, text):
        stored.append(profile)
        auth_vault.lock()  # the device sign-in has written its answer; the renewal after it finds a locked vault

    monkeypatch.setattr(Vault, "unlock", unlock)
    monkeypatch.setattr(bridge.helper, "store", store)
    if request.param == "device":
        patch_device_login(monkeypatch)
        bridge.portal_device_start("work")
    else:
        auth_vault.lock()
    thread, ended = in_thread(*{"tick": (bridge.renew_tick,), "renew-now": (bridge.renew_now, "work"),
                                "device": (bridge.portal_device_status, "work")}[request.param])
    assert asked.wait(30)

    def finish():
        owner.set()
        thread.join(30)
        assert not thread.is_alive()
        return ended

    yield types.SimpleNamespace(creds=creds, stored=stored, unlocks=unlocks, finish=finish)
    owner.set()
    thread.join(30)


def test_no_request_waits_while_a_renewal_waits_for_the_unlock(waiting_renewal, monkeypatch):
    """DEF-AUTHUI-182-RENEW-WAIT: renew now and a refused portal answer end, and no second unlock request is sent."""
    from jupyterlab_vault_extension.auth import bridge

    def refuse(*args):
        raise urllib.error.HTTPError(START_URL, 500, "refused", {}, None)

    answers = []
    with monkeypatch.context() as portal:
        portal.setattr(bridge.helper, "role_credentials", refuse)
        for call_it in ((bridge.renew_now, "work"),
                        (bridge.portal_login, "work", {"token": "BAD", "sso_region": "eu-north-1"})):
            thread, ended = in_thread(*call_it)
            thread.join(10)
            answers += ended or ["waits"]
    assert "HTTP 500" in answers[0] and "refused the portal session (HTTP 500)" in answers[1], answers
    expires = waiting_renewal.creds["Expiration"]
    for _ in range(2):  # the first one gives the profile a new expiry, for which no unlock request was sent
        thread, ended = in_thread(bridge.renew_now, "work")
        thread.join(10)
        assert ended == [{"profile": "work", "expires": expires}]
    assert len(waiting_renewal.unlocks) == 1

    waiting_renewal.finish()
    assert len(waiting_renewal.unlocks) == 1
    assert bridge.RENEWAL == {} and bridge.ASKED == {}
    assert bridge.read_state()["work"]["expires"] == expires


def test_a_renewal_writes_nothing_for_a_profile_removed_during_the_unlock_wait(waiting_renewal, auth_vault):
    """DEF-AUTHUI-182-RENEW-WAIT: a removal ends during the wait, and the renewal then stops."""
    from jupyterlab_vault_extension.auth import bridge

    waiting_renewal.stored.clear()
    log_start = len(open(bridge._log_path()).read())
    thread, ended = in_thread(bridge.remove, "work")
    thread.join(10)
    assert ended, "the request waits for the unlock"
    state = bridge.read_state()
    assert set(state) == {"work"}

    waiting_renewal.finish()
    assert auth_vault.status()["unlocked"]
    assert bridge.read_state() == state
    assert bridge.RENEWAL == {} and bridge.ASKED == {} and "work" not in bridge.TOKENS
    assert "work" not in read_json(bridge._cache_file()) and waiting_renewal.stored == []
    log_text = open(bridge._log_path()).read()[log_start:]
    assert "failed" not in log_text and "renewed work" not in log_text
    assert not Path(bridge._usage_file()).exists()


@pytest.mark.parametrize("action", ["remove other", "remove", "unlock in remove", "cancel", "disable", "start", "none"])
def test_a_device_approval_waits_for_the_unlock_without_the_lock_of_the_state(auth_vault, monkeypatch, action):
    """A request during the wait ends at once, and one that ends the approval keeps its effect."""
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import Vault

    portal_config_and_state("work")
    with open(home_dir() / ".aws" / "config", "a") as f:
        f.write("\n" + profile_sections(portal_section("other")))
    bridge.helper.note_state("other", added=True)
    patch_portal_credentials(monkeypatch)
    patch_device_login(monkeypatch)
    asked, owner = threading.Event(), threading.Event()

    def unlock(vault):
        asked.set()
        owner.wait(60)
        auth_vault.unlock_recovery(PASS)

    monkeypatch.setattr(Vault, "unlock", unlock)
    bridge.portal_device_start("work")
    auth_vault.lock()
    approval, ended = in_thread(bridge.portal_device_status, "work")
    assert asked.wait(30)
    if action == "unlock in remove":  # the approval ends after the removal has written the state
        uncache = bridge.uncache_profile

        def unlock_first(profile):
            owner.set()
            approval.join(30)
            uncache(profile)

        monkeypatch.setattr(bridge, "uncache_profile", unlock_first)
    early = [{}]
    if action != "none":
        thread, answered = in_thread(*{"remove other": (bridge.remove, "other"), "remove": (bridge.remove, "work"),
                                       "unlock in remove": (bridge.remove, "work"),
                                       "cancel": (bridge.portal_device_cancel, "work"),
                                       "start": (bridge.portal_device_start, "work"),
                                       "disable": (bridge.portal_device_disable, "work")}[action])
        thread.join(10)
        early = list(answered)
    owner.set()
    approval.join(30)
    assert len(early) == 1 and isinstance(early[0], dict), "the request waits for the unlock"
    state, stored = bridge.read_state(), {e["name"] for e in auth_vault.list_entries()}
    if action in ("remove other", "none"):
        assert ended[0]["status"] == "done" and state["work"]["refresh_token"] is True
        assert "aws-sso-refresh/work" in stored
        assert state["other"] == ({"excluded": True} if action == "remove other" else {"added": True})
    else:
        assert ended == ["Auto-renew was cancelled or started again, or the profile was removed, "
                         "before the vault was unlocked"]
        assert stored == set() and not state["work"].get("refresh_token")
        assert (state["work"] == {"excluded": True}) == (action in ("remove", "unlock in remove"))
        assert ("work" in bridge.PENDING) == (action == "start")


def test_no_vault_call_waits_for_the_unlock_wait_of_another_profile(auth_vault, monkeypatch, capsys):
    """DEF-AUTHUI-185-CALLER-LOCK: each call ends at its own limit, and one notification serves them all."""
    from jupyterlab_vault_extension import cli
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import Vault, client

    for name in ("JUPYTERLAB_PASSKEY_CALLER", "JLAB_PASSKEY_CALLER"):
        monkeypatch.delenv(name, raising=False)
    portal_config_and_state("work", expires=iso(60))
    with open(home_dir() / ".aws" / "config", "a") as f:
        f.write("\n" + profile_sections(portal_section("other")))
    bridge.helper.note_state("other", added=True, sso_region="eu-north-1")
    auth_vault.add("aws-sso-token/work", {"password": "TOKEN", "notes": {"sso_region": "eu-north-1"}})
    creds = patch_portal_credentials(monkeypatch)
    patch_device_login(monkeypatch)
    raised, asked = [], threading.Event()
    monkeypatch.setattr(cli, "_trigger", lambda *a, **k: raised.append(cli._caller()) or asked.set())
    monkeypatch.setattr(client, "WAIT_POLL", 0.01)
    monkeypatch.setattr(Vault.__init__, "__defaults__", (0.1,))  # the 120 s of the other calls, not of the renewal
    bridge.portal_device_start("other")
    auth_vault.lock()
    renewal, renewed = in_thread(bridge.renew_now, "work")
    assert asked.wait(30)
    answers = []
    for call_it in ((bridge.portal_device_status, "other"), (bridge.vault_token, "other"),
                    (bridge.portal_device_disable, "other")):
        thread, ended = in_thread(*call_it)
        thread.join(10)
        answers += ended or ["waits"]
    assert answers == [client.LOCKED, client.LOCKED,
                       {"profile": "other", "refresh_token": False, "disabled": True}]
    assert renewal.is_alive() and raised == ["aws · work"]

    auth_vault.unlock_recovery(PASS)
    renewal.join(30)
    assert renewed == [{"profile": "work", "expires": creds["Expiration"]}] and len(raised) == 1


class _TurnClock:
    """The clock of several waiting threads: it moves on when all of them sleep, to the first that wakes."""

    def __init__(self):
        self.now, self.threads, self.sleeps, self.plan = 0.0, 0, [], []
        self.turn = threading.Condition()

    def __getattr__(self, name):
        return getattr(time, name)

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        with self.turn:
            mine = (self.now + seconds, threading.get_ident())
            self.sleeps.append(mine)
            self.turn.notify_all()
            assert self.turn.wait_for(
                lambda: len(self.sleeps) == self.threads and min(self.sleeps) == mine, 60)
            self.sleeps.remove(mine)
            self.now = mine[0]
        while self.plan and self.plan[0][0] <= self.now:
            self.plan.pop(0)[1]()

    def run(self, call, *args):
        """in_thread() for a thread of this clock; its list gets the result and the second of the end."""
        def timed():
            try:
                return call(*args), self.now
            finally:
                with self.turn:
                    self.threads -= 1
                    self.turn.notify_all()

        with self.turn:
            self.threads += 1
        return in_thread(timed)


@pytest.fixture
def renewal_wait(auth_vault, monkeypatch):
    """wait(first, *plan) starts the renewal of work on a locked vault, behind the notification of the approval
    of other when first is "approval"; plan holds (second, call) pairs. It returns the result of the renewal,
    the second of its end and the second that the page named; wait.raised holds (second, caller, seconds)."""
    from jupyterlab_vault_extension import cli
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import client

    for name in ("JUPYTERLAB_PASSKEY_CALLER", "JLAB_PASSKEY_CALLER"):
        monkeypatch.delenv(name, raising=False)
    portal_config_and_state("work", expires=iso(60))
    with open(home_dir() / ".aws" / "config", "a") as f:
        f.write("\n" + profile_sections(portal_section("other")))
    bridge.helper.note_state("other", added=True, sso_region="eu-north-1")
    auth_vault.add("aws-sso-token/work", {"password": "TOKEN", "notes": {"sso_region": "eu-north-1"}})
    patch_portal_credentials(monkeypatch)
    patch_device_login(monkeypatch)
    bridge.portal_device_start("other")
    auth_vault.lock()
    clock, renewals, named = _TurnClock(), [], []
    began = datetime.now(timezone.utc).replace(microsecond=0)
    for module in (cli, client, bridge):
        monkeypatch.setattr(module, "time", clock)
    monkeypatch.setattr(bridge, "now_iso", lambda seconds=0: (
        began + timedelta(seconds=clock.now + seconds)).isoformat(timespec="seconds"))

    def read_page():
        until = datetime.fromisoformat(bridge.RENEWAL["work"]["until"])
        named.append((until - began).total_seconds())

    def renew():
        renewals.append(clock.run(bridge.renew, "work", bridge.read_state()["work"]))

    def trigger(command, args, label, message, seconds=None):
        wait.raised.append((round(clock.now), cli._caller(), round(seconds)))
        wait.nonces.append(args["nonce"])
        # Not `if not renewals`: the thread of a renewal can come here before renew() appends it.
        if cli._caller() == "aws · other":
            renew()

    monkeypatch.setattr(cli, "_trigger", trigger)

    def wait(first, *plan):
        clock.plan = [(2, read_page), *plan]
        if first == "approval":
            clock.run(bridge.portal_device_status, "other")[0].join(60)
        else:
            renew()
        thread, ended = renewals[0]
        thread.join(60)
        return (*ended[0], named[0])

    wait.raised, wait.nonces = [], []
    return wait


def test_a_renewal_asks_again_after_a_shared_notification_that_nobody_answered(renewal_wait):
    """DEF-AUTHUI-186-SHARED-WAIT: the renewal ends at the second that the page names, not with the shorter wait."""
    result, ended, named = renewal_wait("approval")
    (first, second) = renewal_wait.raised
    assert first == (0, "aws · other", 120)
    # The second one comes after the window of the first, and lasts until the named end.
    assert second[1] == "aws · work" and 120 <= second[0] <= 122 and second[0] + second[2] == 300
    assert result is None and named == 300 and 0 <= ended - named < 1


def test_an_unlock_during_the_second_notification_renews(renewal_wait, auth_vault):
    result, ended, _ = renewal_wait("approval", (200, lambda: auth_vault.unlock_recovery(PASS)))
    assert result and 200 <= ended < 202
    assert [caller for _, caller, _ in renewal_wait.raised] == ["aws · other", "aws · work"]


def test_a_refused_shared_notification_ends_the_renewal_wait(renewal_wait):
    from jupyterlab_vault_extension import relay

    def refuse():
        nonce = renewal_wait.nonces[0]
        relay.stage(nonce, "json", json.dumps({"nonce": nonce, "ok": False, "error": "not-allowed"}))

    result, ended, _ = renewal_wait("approval", (60, refuse))
    assert result is None and 60 <= ended < 63
    assert renewal_wait.raised == [(0, "aws · other", 120)]


def test_a_renewal_whose_own_notification_nobody_answers_raises_one(renewal_wait):
    result, ended, named = renewal_wait("renewal")
    assert result is None and named == 300 and 0 <= ended - named < 1
    assert renewal_wait.raised == [(0, "aws · work", 300)]


@pytest.mark.parametrize("ended_by", ["removal", "renew now", "Auto-renew off"])
def test_a_renewal_that_the_page_no_longer_shows_asks_no_more(renewal_wait, ended_by):
    """It happens while the notification of the approval is shared, so the end of that one raises none for work."""
    from jupyterlab_vault_extension.auth import bridge

    def event():
        if ended_by == "removal":
            bridge.remove("work")
        elif ended_by == "Auto-renew off":
            bridge.config("work", "portal-token", "", auto_renew=False)
        else:
            bridge.helper.note_state("work", cache_token=True)
            bridge.cache_token("work", "TOKEN", "eu-north-1")
            bridge.renew_now("work")

    renewal_wait("approval", (60, event))
    assert renewal_wait.raised == [(0, "aws · other", 120)]


@pytest.mark.parametrize("line", ["the vault is locked - run it", "no vault at x"])
def test_an_unlock_that_ends_at_once_ends_the_renewal_wait(monkeypatch, line):
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import Vault, client

    asked = []

    def unlock(vault):
        asked.append(vault.timeout)
        raise client.VaultClientError(line, "locked")

    monkeypatch.setattr(Vault, "unlock", unlock)
    assert bridge._unlock_vault("work") is False and len(asked) == 1


def test_a_cache_fill_during_a_sign_in_keeps_the_parts_of_one_session(auth_vault, monkeypatch):
    """The key and the token of a session are two vault entries, and a sign-in writes both."""
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import Vault

    write_config(profile_sections(saml_section("work")))
    write_state({"work": {"cache_token": True, "azlogin": False}})
    monkeypatch.setattr(bridge.az, "parse_role", lambda saml, want: ("role", "principal"))
    monkeypatch.setattr(bridge.helper, "store", lambda *a: None)
    monkeypatch.setattr(bridge.az, "assume_role", lambda role, principal, saml, *a: {
        "AccessKeyId": saml, "SecretAccessKey": saml, "SessionToken": saml, "Expiration": iso(3600)})
    bridge.login("work", "OLD")
    sign_ins, export = [], Vault.export

    def sign_in_after_the_first_entry(vault, name):
        entry = export(vault, name)
        if not sign_ins:
            sign_ins.append(in_thread(bridge.login, "work", "NEW")[0])
            sign_ins[0].join(1)
        return entry

    monkeypatch.setattr(Vault, "export", sign_in_after_the_first_entry)
    bridge.fill_session_cache("work")
    sign_ins[0].join(30)
    kept = bridge.SESSIONS["work"]
    assert [kept[k] for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")] == ["NEW"] * 3


def test_a_device_approval_without_an_unlock_writes_nothing(auth_vault, monkeypatch):
    """The page gets the reason of the vault, and `auto-renew enable` gets it before its own request ends."""
    from jupyterlab_vault_extension.auth import bridge, client
    from jupyterlab_vault_extension.vault import Vault
    from jupyterlab_vault_extension.vault.client import VaultClientError

    limits = []

    def unlock(vault):
        limits.append(vault.timeout)
        raise VaultClientError("passkey refused by the browser: NotAllowedError", "usage")

    portal_config_and_state("work")
    before = bridge.read_state()
    patch_portal_credentials(monkeypatch)
    patch_device_login(monkeypatch)
    bridge.portal_device_start("work")
    auth_vault.lock()
    monkeypatch.setattr(Vault, "unlock", unlock)
    with pytest.raises(ValueError, match="^passkey refused by the browser: NotAllowedError$"):
        bridge.portal_device_status("work")
    assert len(limits) == 1 and limits[0] < client.PORTAL_TIMEOUT
    auth_vault.unlock_recovery(PASS)
    assert bridge.read_state() == before and auth_vault.list_entries() == []


def test_a_rename_during_the_unlock_wait_is_refused_and_the_renewal_finishes(waiting_renewal, auth_vault):
    """DEF-AUTHUI-183-LOCKED-RENAME: the refusal comes at once; the renewal then stores its result under its name."""
    from jupyterlab_vault_extension.auth import bridge

    waiting_renewal.stored.clear()
    thread, ended = in_thread(bridge.rename, "work", "work-two")
    thread.join(10)
    assert ended == [LOCKED_RENAME]
    assert set(bridge.read_state()) == {"work"}

    waiting_renewal.finish()
    expires = waiting_renewal.creds["Expiration"]
    assert waiting_renewal.stored == ["work"] and len(waiting_renewal.unlocks) == 1
    assert bridge.RENEWAL == {} and bridge.read_state()["work"]["expires"] == expires
    auth_vault.unlock_recovery(PASS)
    assert set(session_entries(auth_vault)) == {"work"}
    assert session_entries(auth_vault)["work"]["aws-session"] == waiting_renewal.creds["SecretAccessKey"]


# DEF-AUTHUI-183-LOCKED-RENAME: a rename moves the session vault entries, or it is refused and changes nothing

FAMILIES = ("aws-session", "aws-session-token", "aws-sso-token", "aws-sso-refresh")
LOCKED_RENAME = ("the vault is locked, so the profile keeps its name; "
                 "unlock the vault, then rename the profile again")


def marked(mark, families=FAMILIES):
    return {family: f"{mark}:{family}" for family in families}


def add_session_entries(vault, name, mark, families=FAMILIES):
    for family, password in marked(mark, families).items():
        vault.add(f"{family}/{name}", {"password": password, "notes": {"sso_region": "eu-north-1", "expires": iso(3600)}})


def session_entries(vault):
    """{profile name in the vault: {family: password}} of every session entry."""
    from jupyterlab_vault_extension.vault import Vault

    found = {}
    for entry in vault.list_entries():
        family, name = entry["name"].split("/", 1)
        if family in FAMILIES:
            found.setdefault(name, {})[family] = Vault().export(entry["name"])["password"]
    return found


@pytest.fixture
def renaming(auth_vault, monkeypatch):
    """The portal profiles work and other and the static profile keys in an open vault. A request for the unlock is
    recorded, and the entries of other and of keys stay as they are."""
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import Vault

    portal_config_and_state("work", refresh_token=True, cache_token=True)
    with open(home_dir() / ".aws" / "config", "a") as f:
        f.write("\n" + profile_sections(portal_section("other"),
                                        static_section("keys", "work", f"{bridge.vault_cp()} work")))
    bridge.helper.note_state("other", token=True, expires=iso(3600), issued=iso(-60))
    bridge.helper.note_state("keys", added=True, method="static-vault")
    add_session_entries(auth_vault, "work", "WORK")
    add_session_entries(auth_vault, "other", "OTHER")
    auth_vault.add("aws/work", {"username": "AKIA-STATIC", "password": "STATIC"})
    bridge.cache_token("work", "WORK:aws-sso-token", "eu-north-1")
    patch_portal_credentials(monkeypatch)
    unlocks = []
    monkeypatch.setattr(Vault, "unlock", lambda vault, **kwargs: unlocks.append(vault))
    yield types.SimpleNamespace(bridge=bridge, vault=auth_vault, unlocks=unlocks,
                                open=lambda: auth_vault.unlock_recovery(PASS))
    auth_vault.unlock_recovery(PASS)
    assert unlocks == [] and session_entries(auth_vault)["other"] == marked("OTHER")
    assert Vault().export("aws/work")["password"] == "STATIC"


def failing_vault(monkeypatch, fails_for, code="server"):
    """Let the vault refuse each call (action, entry name) for which fails_for is true."""
    from jupyterlab_vault_extension.vault import client

    request = client.request

    def answer(method, action, body=None, params=None):
        if fails_for(action, (body or {}).get("name")):
            raise client.VaultClientError("vault failed: no space left", code)
        return request(method, action, body, params)

    monkeypatch.setattr(client, "request", answer)


def test_a_rename_with_a_locked_vault_is_refused_and_works_after_the_unlock(renaming, monkeypatch):
    bridge, vault = renaming.bridge, renaming.vault
    vault.lock()
    before, tokens = state_snapshot(), dict(bridge.TOKENS)
    with pytest.raises(ValueError) as refused:
        bridge.rename("work", "two")
    assert str(refused.value) == LOCKED_RENAME
    assert state_snapshot() == before and bridge.TOKENS == tokens and "work" in tokens
    renaming.open()
    assert session_entries(vault) == {"work": marked("WORK"), "other": marked("OTHER")}

    state, used = bridge.read_state(), []
    assert bridge.rename("work", "two")["name"] == "two"
    assert session_entries(vault) == {"two": marked("WORK"), "other": marked("OTHER")}
    assert bridge.read_state() == {"two": state["work"], "other": state["other"], "keys": state["keys"]}
    assert "work" not in bridge.TOKENS
    credentials = bridge.helper.role_credentials
    monkeypatch.setattr(bridge.helper, "role_credentials", lambda token, *a: used.append(token) or credentials())
    assert bridge.renew_now("two")["expires"] == credentials()["Expiration"]
    assert used == ["WORK:aws-sso-token"]
    assert session_entries(vault)["two"]["aws-session"] == "SK-PORTAL-SENTINEL"


@pytest.mark.parametrize("answer", ["saml", "portal", "device"])
def test_a_rename_is_refused_at_once_while_a_sign_in_waits_for_the_unlock(auth_vault, monkeypatch, answer):
    """The sign-in holds the locks that a rename takes until the owner unlocks the vault; it then ends under its name."""
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import Vault

    write_config(profile_sections(saml_section("work") if answer == "saml" else portal_section("work"),
                                  portal_section("other")))
    write_state({"work": {"sso_region": "eu-north-1", "start_url": START_URL}, "other": {"added": True}})
    creds = patch_portal_credentials(monkeypatch)
    monkeypatch.setattr(bridge.az, "parse_role", lambda saml, want: ("role", "principal"))
    monkeypatch.setattr(bridge.az, "assume_role", lambda *args: creds)
    patch_device_login(monkeypatch)
    asked, owner = threading.Event(), threading.Event()

    def unlock(vault):
        asked.set()
        owner.wait(60)
        auth_vault.unlock_recovery(PASS)

    monkeypatch.setattr(Vault, "unlock", unlock)
    if answer == "device":
        bridge.portal_device_start("work")
    auth_vault.lock()
    sign_in, ended = in_thread(*{
        "saml": (bridge.login, "work", "SAMLResponse-X"),
        "portal": (bridge.portal_login, "work", {"token": "TOKEN", "sso_region": "eu-north-1", "start_url": START_URL}),
        "device": (bridge.portal_device_status, "work")}[answer])
    assert asked.wait(30)
    refused = []
    for name in ("work", "other"):
        thread, answered = in_thread(bridge.rename, name, name + "-two")
        thread.join(10)
        refused += answered or ["waits"]
    owner.set()
    sign_in.join(30)
    assert refused == [LOCKED_RENAME] * 2
    assert ended[0]["profile"] == "work" and set(bridge.read_state()) == {"work", "other"}
    assert set(session_entries(auth_vault)) == {"work"}


def test_a_rename_is_refused_when_the_vault_gives_an_error(renaming, monkeypatch):
    bridge = renaming.bridge
    before = state_snapshot()
    failing_vault(monkeypatch, lambda action, name: action == "entries")
    with pytest.raises(ValueError, match="^the vault gave an error, so the profile keeps its name: "
                                         "vault failed: no space left$"):
        bridge.rename("work", "two")
    assert state_snapshot() == before and "work" in bridge.TOKENS


async def test_a_rename_needs_no_vault_and_a_locked_one_refuses_it_on_the_server(jp_fetch, vault_env):
    """The codes of the vault routes, read by the real client: no vault set up, then a locked vault."""
    from jupyterlab_vault_extension.vault import handlers

    portal_config_and_state("work")
    assert (await post_json(jp_fetch, "rename", {"profile": "work", "name": "two"}))["name"] == "two"
    handlers._service.init(PASS)
    handlers._service.lock()
    code, data, _ = await fails(jp_fetch, "rename", {"profile": "two", "name": "three"})
    assert (code, data) == (400, {"error": LOCKED_RENAME})
    assert set(read_json(data_dir() / "aws-login-bridge-state.json")) == {"two"}


def test_a_static_profile_is_renamed_while_the_vault_is_locked(renaming):
    bridge = renaming.bridge
    renaming.vault.lock()
    assert bridge.rename("keys", "keys-two")["name"] == "keys-two"
    renaming.open()
    assert bridge.vault_static("keys-two") == {"AccessKeyId": "AKIA-STATIC", "SecretAccessKey": "STATIC"}


def test_a_rename_deletes_left_over_entries_with_the_new_name(renaming):
    bridge, vault = renaming.bridge, renaming.vault
    vault.delete("aws-sso-refresh/work")
    add_session_entries(vault, "two", "OLD")
    vault.add("aws/two", {"password": "KEPT"})
    bridge.rename("work", "two")
    assert session_entries(vault) == {"two": marked("WORK", FAMILIES[:3]), "other": marked("OTHER")}
    assert "aws/two" in {e["name"] for e in vault.list_entries()}


@pytest.mark.parametrize("step", ["delete", "rename", "lock", "cache"])
def test_a_rename_that_fails_in_the_middle_puts_everything_back(renaming, monkeypatch, step):
    bridge, vault = renaming.bridge, renaming.vault
    add_session_entries(vault, "two", "OLD", FAMILIES[2:3])
    before, tokens = state_snapshot(), dict(bridge.TOKENS)
    with monkeypatch.context() as m:
        if step == "cache":
            m.setattr(bridge, "_write_cache_payload", lambda data: OSError("no space left"))
        else:
            wrong = "aws-sso-token/" + ("two" if step == "delete" else "work")
            failing_vault(m, lambda action, name: (action, name) == ("delete" if step == "delete" else "rename", wrong),
                          "locked" if step == "lock" else "server")
        with pytest.raises((ValueError, OSError)) as refused:
            bridge.rename("work", "two")
    assert (str(refused.value) == LOCKED_RENAME) == (step == "lock")
    assert "no space left" in str(refused.value) or step == "lock"
    assert session_entries(vault)["work"] == marked("WORK")
    assert state_snapshot() == before and bridge.TOKENS == tokens
    bridge.rename("work", "two")
    assert session_entries(vault)["two"] == marked("WORK")


@pytest.mark.parametrize("code, reason", [
    ("server", "the vault gave an error, so the profile keeps its name: vault failed: no space left"),
    ("locked", "the vault is locked, so the profile keeps its name")])
def test_a_rename_names_the_entries_that_the_vault_did_not_give_back(renaming, monkeypatch, code, reason):
    """The owner must not rename the profile before these entries: the next rename deletes entries with the new name."""
    bridge, vault = renaming.bridge, renaming.vault
    before = state_snapshot()
    failing_vault(monkeypatch, lambda action, name: action == "rename" and name != "aws-session/work", code)
    with pytest.raises(ValueError) as refused:
        bridge.rename("work", "two")
    assert str(refused.value) == (
        f"the rename could not be completed ({reason}); profile 'work' keeps its name, but these vault entries can have "
        "the new one: aws-session/two, aws-session-token/two; first give them their former names, which end with "
        "'/work', in the vault, and only after that rename the profile again")
    assert state_snapshot() == before
    assert session_entries(vault)["work"] == marked("WORK", FAMILIES[1:])


# DEF-AUTHUI-184-KEY-CACHE: the session helper reads the kernel key of a profile before the vault

def session_text(mark):
    return json.dumps({"Version": 1, "AccessKeyId": f"AKIA-{mark}", "SecretAccessKey": f"SK-{mark}",
                       "SessionToken": f"ST-{mark}", "Expiration": iso(3600)}) + "\n"


def test_a_rename_deletes_the_kernel_keys_of_both_names(renaming):
    helper = renaming.bridge.helper
    kept = session_text("OTHER")
    for name, text in (("work", session_text("WORK")), ("two", session_text("OLD")), ("other", kept)):
        helper.keyctl("padd", "user", helper.DESC + name, "@u", data=text)
    renaming.bridge.rename("work", "two")
    assert {name: helper.cached(name) for name in ("work", "two", "other")} == {"work": None, "two": None, "other": kept}


def test_an_azure_sign_in_replaces_the_kernel_key(auth_vault, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(saml_section("saml")))
    bridge.helper.store("saml", session_text("FORMER"))
    creds = {key: value for key, value in json.loads(session_text("NEW")).items() if key != "Version"}  # as aws answers
    monkeypatch.setattr(bridge.az, "parse_role", lambda saml, want: ("role", "principal"))
    monkeypatch.setattr(bridge.az, "assume_role", lambda *args: creds)
    bridge.login("saml", "SAMLResponse-X")
    assert json.loads(bridge.helper.cached("saml")) == {"Version": 1, **creds}  # aws needs the version


def test_azlogin_replaces_the_kernel_key(auth_env, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    def unwritable(*args, **kwargs):
        raise OSError("no space left")

    # azlogin resolves the helper on its own; another one would write to the key ring of the user
    monkeypatch.setenv("AWS_LOGIN_BRIDGE_HELPER", bridge.HELPER)
    bridge.helper.store("saml", session_text("FORMER"))
    creds = {key: value for key, value in json.loads(session_text("NEW")).items() if key != "Version"}
    bridge.az.record_bridge_state("saml", "role", creds)
    assert json.loads(bridge.helper.cached("saml")) == {"Version": 1, **creds}
    assert bridge.read_state()["saml"]["expires"] == creds["Expiration"]
    bridge.helper.store("saml", session_text("FORMER"))
    with monkeypatch.context() as m:
        m.setattr(bridge.helper, "note_state", unwritable)
        with pytest.raises(OSError):  # run_login() reports it and ends the sign-in as completed
            bridge.az.record_bridge_state("saml", "role", creds)
    assert json.loads(bridge.helper.cached("saml")) == {"Version": 1, **creds}
    monkeypatch.delattr(bridge.helper, "store")  # a custom session helper without a kernel key
    bridge.az.record_bridge_state("saml", "custom", creds)
    assert bridge.read_state()["saml"]["role"] == "custom"


def test_a_removal_keeps_a_state_write_of_the_background_pass():
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("work")
    with bridge._state_lock():
        state = bridge.read_state()
        thread, ended = in_thread(bridge.remove, "work")
        thread.join(1)
        assert ended == [], "the removal does not wait for the open write"
        bridge._write_state({**state, "other": {"token": True}})
    thread.join(30)
    assert ended == [{"removed": "work"}]
    assert bridge.read_state() == {"work": {"excluded": True}, "other": {"token": True}}


@pytest.mark.parametrize("profile", ["missing", ["portal"], {"a": 1}, None])
def test_an_unknown_profile_value_gives_the_same_error(profile):
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("portal")
    for call_it, message in (
            (lambda: bridge.login(profile, "X"), f"profile {profile} has no Azure SAML settings"),
            (lambda: bridge.portal_device_status(profile), f"no device login pending for {profile!r}; "
                                                           "switch Auto-renew on to start one"),
            (lambda: bridge.renew_now(profile), f"profile {profile!r} is not a bridge profile"),
            (lambda: bridge.rename(profile, "new"), f"profile {profile!r} is not a bridge profile")):
        with pytest.raises(ValueError) as exc:
            call_it()
        assert str(exc.value) == message
    with pytest.raises(TypeError if isinstance(profile, (list, dict)) else SystemExit):
        bridge.portal_login(profile, {})


# --------------------------------------------------------------------------- #
# state directory modes and legacy compatibility
# --------------------------------------------------------------------------- #


async def test_state_dirs_and_files_are_owner_only_and_data_dir_overrides(
        jp_fetch, tmp_path, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    await post_json(jp_fetch, "configure", {
        "profile": "modes-one", "method": "static-vault", "group": "Ops", "vault_service": "svc"})
    bridge.cache_token("modes-one", "TOKEN", "eu-north-1")
    bridge.log_line(20, "mode check")
    assert (data_dir() / "aws-login-bridge-state.json").exists()
    assert stat.S_IMODE(data_dir().stat().st_mode) == 0o700
    for name in ("aws-login-bridge-state.json", "cache.json", "bridge.log", "usage.json"):
        assert stat.S_IMODE((data_dir() / name).stat().st_mode) == 0o600, name
    assert stat.S_IMODE((home_dir() / ".aws").stat().st_mode) == 0o700
    assert stat.S_IMODE((home_dir() / ".aws" / "config").stat().st_mode) == 0o600

    second = tmp_path / "second-data"
    first_state = (data_dir() / "aws-login-bridge-state.json").read_bytes()
    use_data_dir(monkeypatch, second)
    await post_json(jp_fetch, "configure", {
        "profile": "modes-two", "method": "static-vault", "group": "Ops", "vault_service": "svc"})
    bridge.cache_token("modes-two", "TOKEN2", "eu-north-1")
    bridge.log_line(20, "override check")
    assert bridge.STATE.startswith(str(second))
    assert stat.S_IMODE(second.stat().st_mode) == 0o700
    for name in ("aws-login-bridge-state.json", "cache.json", "bridge.log", "usage.json"):
        assert stat.S_IMODE((second / name).stat().st_mode) == 0o600, name
    assert (data_dir() / "aws-login-bridge-state.json").read_bytes() == first_state


async def test_back_compatible_legacy_data_reads_in_place(jp_fetch, auth_vault):
    from jupyterlab_vault_extension.auth import bridge

    config_path = write_config(f"[profile legacy]\nregion = eu-north-1\n"
                               f"portal_account_id = {ACCOUNT}\n"
                               f"portal_role_name = {ROLE}\n"
                               f"portal_start_url = {START_URL}\n"
                               f"credential_process = {bridge.session_cp()} legacy\n")
    credentials_path = home_dir() / ".aws" / "credentials"
    credentials_path.write_text("[legacy]\naws_access_key_id = AKIA-LOCAL\n")
    credentials_path.chmod(0o600)
    legacy_state = {
        "legacy": {"token": True, "auto_renew": True, "cache_token": True,
                   "expires": iso(7200), "issued": iso(-60), "sso_region": "eu-north-1",
                   "start_url": START_URL, "group": "Legacy", "setup_link": ""},
        "__group_colours__": {"legacy": "mint"},
    }
    legacy_state_path = write_state(legacy_state, base=home_dir() / ".aws")
    cache_path = legacy_dir() / "cache.json"
    legacy_dir().mkdir(parents=True, exist_ok=True)
    legacy_dir().chmod(0o700)
    cache_path.write_text(json.dumps({"legacy": {"kind": "portal-token",
                                                  "token": "LEGACY-TOKEN", "sso_region": "eu-north-1"}}))
    cache_path.chmod(0o600)
    log_path = legacy_dir() / "bridge.log"
    log_path.write_text("")
    log_path.chmod(0o600)
    auth_vault.add("aws-sso-refresh/legacy", {"password": "LEGACY-REFRESH-BUNDLE"})

    bridge._select_state_location()
    bridge.load_cached_secrets()
    assert bridge.LEGACY_ACTIVE is True and bridge.STATE == str(legacy_state_path)
    config_before = config_path.read_bytes()
    credentials_before = credentials_path.read_bytes()
    profiles = await get_json(jp_fetch, "profiles")
    assert [p["name"] for p in profiles] == ["legacy"]
    assert profiles[0]["group"] == "Legacy" and profiles[0]["token_cached"] is True
    assert profiles[0]["vault_synced"] is True
    assert await get_json(jp_fetch, "group-colours") == {"colours": {"legacy": "mint"}}
    payload = await get_json(jp_fetch, "token", headers={"X-AWS-Bridge-Token": "1"},
                             params={"profile": "legacy"})
    assert payload["token"] == "LEGACY-TOKEN"
    assert bridge.vault_refresh("legacy") == "LEGACY-REFRESH-BUNDLE"
    assert config_path.read_bytes() == config_before
    assert credentials_path.read_bytes() == credentials_before
    assert not data_dir().exists()
    assert legacy_state_path.exists() and cache_path.exists()


async def test_legacy_paths_used_in_place_then_migrate_moves_bytes(jp_fetch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(portal_section("legacy")))
    legacy_state = {"legacy": {"token": True, "auto_renew": True, "expires": iso(7200),
                               "issued": iso(-60), "sso_region": "eu-north-1",
                               "start_url": START_URL, "group": "Legacy"}}
    state_path = write_state(legacy_state, base=home_dir() / ".aws")
    legacy_dir().mkdir(parents=True, exist_ok=True)
    legacy_dir().chmod(0o700)
    cache_path = legacy_dir() / "cache.json"
    cache_path.write_text(json.dumps({"legacy": {"kind": "portal-token", "token": "T",
                                                  "sso_region": "eu-north-1"}}))
    log_path = legacy_dir() / "bridge.log"
    log_path.write_text("legacy log\n")
    state_bytes, cache_bytes, log_bytes = (state_path.read_bytes(), cache_path.read_bytes(),
                                           log_path.read_bytes())
    bridge._select_state_location()
    assert bridge.LEGACY_ACTIVE is True and bridge.STATE == str(state_path)
    assert [p["name"] for p in await get_json(jp_fetch, "profiles")] == ["legacy"]
    assert state_path.exists() and cache_path.exists() and not data_dir().exists()
    log_bytes = log_path.read_bytes()
    assert log_bytes.startswith(b"legacy log\n") and b"HTTP/1.1 200" in log_bytes

    moved = bridge.migrate_legacy_data()
    assert moved == 3
    assert bridge.LEGACY_ACTIVE is False
    assert bridge.STATE == str(data_dir() / "aws-login-bridge-state.json")
    assert (data_dir() / "aws-login-bridge-state.json").read_bytes() == state_bytes
    assert (data_dir() / "cache.json").read_bytes() == cache_bytes
    assert (data_dir() / "bridge.log").read_bytes() == log_bytes
    assert not state_path.exists() and not cache_path.exists() and not log_path.exists()
    assert [p["name"] for p in await get_json(jp_fetch, "profiles")] == ["legacy"]


# --------------------------------------------------------------------------- #
# errors, usage and shared helpers
# --------------------------------------------------------------------------- #


async def test_known_errors_are_400_and_unexpected_are_500_generic(jp_fetch, monkeypatch, caplog):
    from jupyterlab_vault_extension.auth import bridge

    cases = [
        (ValueError("bad input"), 400, "bad input"),
        (bridge._CliFail("cli refused"), 400, "cli refused"),
        (urllib.error.HTTPError("https://example.test", 401, "Unauthorized", {}, None), 400, "401"),
        (SystemExit("azlogin helper failed"), 400, "azlogin helper failed"),
        (RuntimeError("SECRET-UNEXPECTED"), 500, "internal error"),
    ]
    for error, status, needle in cases:
        monkeypatch.setattr(bridge, "profiles", lambda err=error: (_ for _ in ()).throw(err))
        code, data, _ = await fails(jp_fetch, "profiles", method="GET")
        assert code == status, (error, code, data)
        assert needle in data["error"], (error, data)
        if status == 500:
            assert data == {"error": "internal error"}
            assert "SECRET-UNEXPECTED" not in json.dumps(data)
    log_text = Path(bridge._log_path()).read_text()
    assert "SECRET-UNEXPECTED" not in log_text
    assert "GET /profiles failed: RuntimeError" in log_text


async def test_unparsable_config_answers_500_generic_without_secret(jp_fetch):
    from jupyterlab_vault_extension.auth import bridge

    write_config("aws_secret_access_key = CONFIG-SECRET-MUST-NOT-LEAK\n[profile a]\nregion = eu-west-1\n")
    code, data, _ = await fails(jp_fetch, "profiles", method="GET")
    assert code == 500 and data == {"error": "internal error"}
    code, data, _ = await fails(jp_fetch, "token", method="GET", params={"profile": "a"})
    assert code == 403 and data == {"error": "forbidden"}
    code, data, _ = await fails(jp_fetch, "token", method="GET",
                                headers={"X-AWS-Bridge-Token": "1"}, params={"profile": "a"})
    assert code == 500 and data == {"error": "internal error"}
    log_text = Path(bridge._log_path()).read_text()
    assert "CONFIG-SECRET-MUST-NOT-LEAK" not in log_text
    assert usage_counts() == {"web token - config": 1}


async def test_route_error_redacts_secrets_logs_and_counts_usage(jp_fetch, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("portal", token=False, auto_renew=False)
    secret = "SECRET-TOKEN-MUST-NOT-LEAK"
    monkeypatch.setattr(bridge, "portal_login",
                        lambda profile, payload: (_ for _ in ()).throw(
                            ValueError(f"portal refused {secret}")))
    code, data, _ = await fails(jp_fetch, "portal", {
        "profile": "portal", "payload": {"token": secret}})
    assert code == 400
    assert secret not in json.dumps(data) and "[redacted]" in data["error"]
    log_text = Path(bridge._log_path()).read_text()
    assert secret not in log_text
    assert "POST /portal failed:" in log_text
    assert "request 127.0.0.1 POST" in log_text
    assert usage_counts() == {"web portal portal-token invalid": 1}


async def test_usage_web_requests_counted_and_guards_do_not_count(jp_fetch):
    from jupyterlab_vault_extension.auth import bridge

    portal_config_and_state("portal", token=True, auto_renew=False)
    bridge.TOKENS["portal"] = ("TOKEN", "eu-north-1")
    await get_json(jp_fetch, "profiles")
    await get_json(jp_fetch, "group-colours")
    code, _, _ = await fails(jp_fetch, "token", method="GET", params={"profile": "portal"})
    assert code == 403
    code, _, _ = await fails(jp_fetch, "nothing", method="POST", body={})
    assert code == 404
    with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
        await call(jp_fetch, "group-colour", body={"group": "G", "colour": "mint"},
                   method="POST", headers={"Content-Type": "text/plain"})
    assert exc.value.code == 403
    assert usage_counts() == {}

    await get_json(jp_fetch, "token", headers={"X-AWS-Bridge-Token": "1"},
                   params={"profile": "portal"})
    await post_json(jp_fetch, "group-colour", {"group": "G", "colour": "mint"})
    await post_json(jp_fetch, "settings", {"profile": "portal", "cache_token": False})
    assert usage_counts() == {
        "web token portal-token ok": 1,
        "web group-colour - ok": 1,
        "web settings portal-token ok": 1,
    }
    await post_json(jp_fetch, "group-colour", {"group": "G", "colour": "default"},
                    headers={"X-AWS-Bridge-CLI": "1"})
    assert "web group-colour - ok" in usage_counts()
    assert usage_counts()["web group-colour - ok"] == 1


async def test_shared_helpers_are_imported_from_the_extension(jp_fetch):
    import jupyterlab_vault_extension.auth as auth_package
    from jupyterlab_vault_extension import cli, routes
    from jupyterlab_vault_extension.auth import azlogin, bridge, handlers
    from jupyterlab_vault_extension.vault import client

    assert callable(auth_package.load_script)
    assert Path(bridge.__file__).parent == Path(auth_package.__file__).parent
    assert callable(handlers.setup_auth_handlers) and callable(handlers.run_renew_tick)
    assert handlers.json_body is routes.json_body
    assert client._cli is cli
    assert handlers._CliFail is bridge._CliFail
    assert handlers._redact_renew_error is bridge._redact_renew_error
    assert isinstance(handlers.ROUTES, dict)
    assert callable(bridge._data_dir) and callable(bridge._select_state_location)
    assert "from jupyterlab_vault_extension.vault import Vault" in Path(bridge.__file__).read_text()
    assert "from jupyterlab_vault_extension.vault import Vault" in Path(azlogin.__file__).read_text()
    await jp_fetch("jupyterlab-vault-extension", "auth", "profiles")


def test_no_http_server_symbols_or_forever_loop_in_auth_package():
    from jupyterlab_vault_extension.auth import bridge

    auth_dir = Path(bridge.__file__).parent
    for path in auth_dir.glob("*.py"):
        text = path.read_text()
        for banned in ("http.server", "ThreadingHTTPServer", "BaseHTTPRequestHandler", "8765"):
            assert banned not in text, (path.name, banned)
    assert not hasattr(bridge, "renew_loop")
    assert "while True" not in Path(bridge.__file__).read_text().split("def renew_tick", 1)[1].split("\ndef ", 1)[0]


def test_azlogin_names_a_missing_optional_package(monkeypatch, capsys):
    import importlib.util

    from jupyterlab_vault_extension.auth import azlogin as az

    real = importlib.util.find_spec

    def missing(name, real_find=real):
        return None if name == "textual" else real_find(name)

    with monkeypatch.context() as m:
        m.setattr(importlib.util, "find_spec", missing)
        with pytest.raises(SystemExit) as exc:
            az._preflight(need_tui=True)
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "textual>=0.80" in err

    def missing_playwright(name, real_find=real):
        return None if name == "playwright" else real_find(name)

    with monkeypatch.context() as m:
        m.setattr(importlib.util, "find_spec", missing_playwright)
        with pytest.raises(SystemExit) as exc:
            az._preflight(need_tui=False)
        assert exc.value.code == 1
        assert "playwright" in capsys.readouterr().err
