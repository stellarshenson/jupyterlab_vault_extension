"""The auth routes inside the Jupyter server: guards, shapes, vault, renew and legacy data."""

import json
import stat
import threading
import types
import urllib.error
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
