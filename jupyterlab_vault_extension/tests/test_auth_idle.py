"""The authentication bridge turns off after 10 minutes without an auth route request."""

import asyncio
import json
import time

import pytest
from jupyter_server.utils import url_path_join

from .auth_support import (
    START_URL,
    auth_env,
    iso,
    portal_section,
    profile_sections,
    saml_section,
    static_section,
    write_config,
    write_state,
)

AUTH = ("jupyterlab-vault-extension", "auth")


@pytest.fixture(autouse=True)
def reset_idle_state():
    from jupyterlab_vault_extension.auth import handlers, relay

    relay.stop_all()
    with handlers._idle_lock:
        handlers._asleep = False
        handlers._last_activity = None
    yield
    relay.stop_all()
    with handlers._idle_lock:
        handlers._asleep = False
        handlers._last_activity = None


def _leave_clean(handlers):
    """End each test with the renewal loop running and the bridge awake."""
    with handlers._idle_lock:
        handlers._asleep = False
        handlers._last_activity = time.monotonic()
    if handlers._renewal_callback is None or not handlers._renewal_callback.is_running():
        handlers.start_renewal_loop()
    assert handlers._renewal_callback.is_running()
    assert handlers._asleep is False


async def test_idle_off_is_ten_minutes_and_start_seeds_clock(jp_fetch):
    from jupyterlab_vault_extension.auth import handlers

    assert handlers.IDLE_OFF_S == 600
    await jp_fetch(*AUTH, "profiles")
    with handlers._idle_lock:
        handlers._asleep = True
        handlers._last_activity = None
    handlers.start_renewal_loop()
    assert handlers._asleep is False
    assert handlers._last_activity is not None
    _leave_clean(handlers)


async def test_tick_after_ten_minutes_idle_turns_off_and_clears_relay_sessions(
        jp_fetch, monkeypatch):
    from jupyterlab_vault_extension.auth import handlers, relay

    await jp_fetch(*AUTH, "profiles")
    saml = relay.start("saml", mode="saml", name="saml", address="https://idp.test/saml")
    oauth = relay.start("oauth", mode="run-any", name="oauth")
    saml.answer = ("U0FNTFhNTFJFU1BPTlNF", "RS")
    oauth.answer = "https://app.test/cb?code=x&state=y"
    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    monkeypatch.setattr(handlers, "run_renew_tick", lambda: pytest.fail("renewed while idle"))

    await handlers._renewal_tick()

    assert handlers._asleep is True
    assert handlers._renewal_callback is None
    for view, session in (("saml", saml), ("oauth", oauth)):
        assert relay.engine.active(view) is None
        assert session.stopped is True
        assert session.answer is None
        assert session.answered.is_set()
        assert relay.state(view)["active"] is False
    _leave_clean(handlers)


async def test_before_ten_minutes_bridge_stays_on_and_renews(jp_fetch, monkeypatch):
    from jupyterlab_vault_extension.auth import handlers, relay

    await jp_fetch(*AUTH, "profiles")
    session = relay.start("oauth", mode="run-any", name="oauth")
    now = time.monotonic()
    with handlers._idle_lock:
        handlers._last_activity = now - (handlers.IDLE_OFF_S - 1)

    assert handlers.idle_sweep(now) is False
    assert handlers._asleep is False
    assert handlers._renewal_callback is not None and handlers._renewal_callback.is_running()

    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - 300
    renewed = []
    monkeypatch.setattr(handlers, "run_renew_tick", lambda: renewed.append(True))
    await handlers._renewal_tick()

    assert renewed == [True]
    assert handlers._asleep is False
    assert handlers._renewal_callback is not None and handlers._renewal_callback.is_running()
    assert relay.engine.active("oauth") is session
    _leave_clean(handlers)


async def test_auth_request_after_idle_starts_loop_and_refreshes_timestamp(jp_fetch):
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch(*AUTH, "profiles")
    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    assert handlers.idle_sweep() is True
    assert handlers._asleep is True
    assert handlers._renewal_callback is None
    old = handlers._last_activity

    await jp_fetch(*AUTH, "profiles")
    assert handlers._asleep is False
    assert handlers._last_activity > old
    assert handlers._renewal_callback is not None and handlers._renewal_callback.is_running()

    # A POST auth route counts as activity and wakes an idle bridge too.
    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    assert handlers.idle_sweep() is True
    assert handlers._renewal_callback is None
    old = handlers._last_activity
    await jp_fetch(*AUTH, "group-colour", method="POST",
                   body=json.dumps({"group": "G", "colour": "mint"}),
                   headers={"Content-Type": "application/json"})
    assert handlers._asleep is False
    assert handlers._last_activity > old
    assert handlers._renewal_callback is not None and handlers._renewal_callback.is_running()
    _leave_clean(handlers)


async def test_profiles_fetch_within_ten_minutes_keeps_bridge_on(jp_fetch):
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch(*AUTH, "profiles")
    before = time.monotonic()
    with handlers._idle_lock:
        handlers._last_activity = before - 500
    await jp_fetch(*AUTH, "profiles")
    assert handlers._last_activity >= before
    assert handlers._asleep is False
    assert handlers._renewal_callback is not None and handlers._renewal_callback.is_running()

    # Ten minutes after the earlier request, the fetch is only about 100 s old.
    assert handlers.idle_sweep(before + 100) is False
    assert handlers._asleep is False
    assert handlers._renewal_callback is not None and handlers._renewal_callback.is_running()
    _leave_clean(handlers)


async def test_wake_call_answers_normally_and_restarts_renewal_loop(jp_fetch, monkeypatch):
    """ACC-AUTH-566-WAKE-CALL."""
    from jupyterlab_vault_extension.auth import handlers

    write_config(profile_sections(portal_section("portal")))
    write_state({"portal": {"auto_renew": False, "expires": iso(3600), "issued": iso(-60),
                            "sso_region": "eu-north-1", "start_url": START_URL}})
    first = await jp_fetch(*AUTH, "profiles")
    expected = json.loads(first.body)
    assert first.code == 200 and [p["name"] for p in expected] == ["portal"]

    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    assert handlers.idle_sweep() is True
    assert handlers._asleep is True and handlers._renewal_callback is None

    started = []
    start = handlers.start_renewal_loop

    def record(*args, **kwargs):
        callback = start(*args, **kwargs)
        started.append(callback)
        return callback

    monkeypatch.setattr(handlers, "start_renewal_loop", record)
    woken = await jp_fetch(*AUTH, "profiles")

    assert woken.code == 200
    assert json.loads(woken.body) == expected
    assert len(started) == 1
    assert handlers._renewal_callback is started[0]
    assert handlers._renewal_callback.is_running()
    assert handlers._asleep is False
    _leave_clean(handlers)


async def test_unauthenticated_call_does_not_wake_sleeping_bridge(
        jp_fetch, http_server_client, jp_base_url):
    """ACC-AUTH-567-WAKE-AUTH."""
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch(*AUTH, "profiles")
    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    assert handlers.idle_sweep() is True
    assert handlers._asleep is True and handlers._renewal_callback is None
    old = handlers._last_activity
    path = url_path_join(jp_base_url, "jupyterlab-vault-extension", "auth", "profiles")

    refused_get = await http_server_client.fetch(path, raise_error=False)
    assert refused_get.code == 403
    assert isinstance(json.loads(refused_get.body), dict)

    refused_post = await http_server_client.fetch(
        path, method="POST", body="{}",
        headers={"Cookie": "_xsrf=x", "X-XSRFToken": "x", "Content-Type": "application/json"},
        raise_error=False)
    assert refused_post.code == 403

    assert handlers._asleep is True
    assert handlers._last_activity == old
    assert handlers._renewal_callback is None
    _leave_clean(handlers)


async def test_calls_together_after_idle_start_one_renewal_loop(jp_fetch, monkeypatch):
    """ACC-AUTH-568-WAKE-ONE."""
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch(*AUTH, "profiles")
    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    assert handlers.idle_sweep() is True
    assert handlers._renewal_callback is None

    started = []
    start = handlers.start_renewal_loop

    def record(*args, **kwargs):
        callback = start(*args, **kwargs)
        started.append(callback)
        return callback

    monkeypatch.setattr(handlers, "start_renewal_loop", record)
    responses = await asyncio.gather(*(jp_fetch(*AUTH, "profiles") for _ in range(6)))

    assert all(r.code == 200 and json.loads(r.body) == [] for r in responses)
    assert len(started) == 1
    assert handlers._renewal_callback is started[0]
    assert handlers._renewal_callback.is_running()
    assert handlers._asleep is False
    _leave_clean(handlers)


async def test_only_authenticated_auth_routes_reset_idle_and_wake(jp_fetch, vault_env):
    """ACC-AUTH-569-WAKE-ACTIVITY."""
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch(*AUTH, "profiles")

    before = time.monotonic()
    with handlers._idle_lock:
        handlers._last_activity = before - 500
    page = await jp_fetch(*AUTH, "page")
    assert page.code == 200
    assert handlers._last_activity >= before
    assert handlers._asleep is False

    before = time.monotonic()
    with handlers._idle_lock:
        handlers._last_activity = before - 500
    cli = await jp_fetch(*AUTH, "profiles", headers={"X-AWS-Bridge-CLI": "1"})
    assert cli.code == 200 and json.loads(cli.body) == []
    assert handlers._last_activity >= before
    assert handlers._asleep is False

    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - 300
    old = handlers._last_activity
    health = await jp_fetch("jupyterlab-vault-extension", "health")
    assert health.code == 200 and json.loads(health.body) == {"ok": True}
    assert handlers._last_activity == old
    assert handlers._asleep is False

    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    assert handlers.idle_sweep() is True
    old = handlers._last_activity
    health = await jp_fetch("jupyterlab-vault-extension", "health")
    assert health.code == 200
    assert handlers._asleep is True
    assert handlers._last_activity == old
    assert handlers._renewal_callback is None

    vault = await jp_fetch("jupyterlab-vault-extension", "vault", "status")
    assert vault.code == 200
    assert handlers._asleep is True
    assert handlers._last_activity == old
    assert handlers._renewal_callback is None

    page = await jp_fetch(*AUTH, "page")
    assert page.code == 200
    assert handlers._asleep is False
    assert handlers._last_activity > old
    assert handlers._renewal_callback is not None and handlers._renewal_callback.is_running()
    _leave_clean(handlers)


async def test_idle_off_clears_relay_sessions_and_keeps_bridge_memory(jp_fetch, monkeypatch):
    """ACC-AUTH-570-WAKE-STATE."""
    from jupyterlab_vault_extension.auth import bridge, handlers, relay

    monkeypatch.setattr(bridge.az, "build_login_url",
                        lambda tenant, app: f"https://login.test/{tenant}/{app}")
    write_config(profile_sections(
        portal_section("portal"), saml_section("saml"),
        static_section("static", service="static/svc")))
    write_state({
        "portal": {"token": True, "auto_renew": False, "expires": iso(7200), "issued": iso(-60),
                   "sso_region": "eu-north-1", "start_url": START_URL, "cache_token": True},
        "saml": {"method": "saml-passkey", "expires": iso(7200), "issued": iso(-60),
                 "cache_token": True},
        "static": {"added": True, "method": "static-vault", "vault_synced": True,
                   "cache_token": True},
    })
    bridge.TOKENS["portal"] = ("PORTAL-TOKEN-SENTINEL", "eu-north-1")
    bridge.SESSIONS["saml"] = {
        "AccessKeyId": "AKIA-SAML-SENTINEL", "SecretAccessKey": "SK-SAML-SENTINEL",
        "SessionToken": "ST-SAML-SENTINEL", "Expiration": iso(7200),
    }
    bridge.STATIC_KEYS["static"] = {
        "AccessKeyId": "AKIA-STATIC-SENTINEL", "SecretAccessKey": "SK-STATIC-SENTINEL",
    }
    pending = {"profile": "portal", "status": "pending", "interval": 10**9,
               "last_poll": time.time(), "client_secret": "CLIENT-SECRET-SENTINEL",
               "device_code": "DEVICE-CODE-SENTINEL", "expires_at": iso(600),
               "sso_region": "eu-north-1", "user_code": "ABCD-EFGH",
               "verification_uri": START_URL}
    bridge.PENDING["portal"] = pending

    profiles_before = json.loads((await jp_fetch(*AUTH, "profiles")).body)
    tokens_before = {
        name: json.loads((await jp_fetch(*AUTH, "token", params={"profile": name},
                                         headers={"X-AWS-Bridge-Token": "1"})).body)
        for name in ("portal", "saml", "static")
    }
    pending_before = dict(pending)
    device_before = json.loads((await jp_fetch(
        *AUTH, "portal-device", params={"profile": "portal"})).body)
    assert device_before == {"status": "pending"}
    state_before = bridge.read_state()

    session = relay.start("oauth", mode="run-any", name="oauth")
    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    assert handlers.idle_sweep() is True

    assert handlers._asleep is True and handlers._renewal_callback is None
    assert relay.engine.active("oauth") is None
    assert session.stopped is True and session.answer is None and session.answered.is_set()
    assert bridge.TOKENS["portal"] == ("PORTAL-TOKEN-SENTINEL", "eu-north-1")
    assert bridge.SESSIONS["saml"]["AccessKeyId"] == "AKIA-SAML-SENTINEL"
    assert bridge.STATIC_KEYS["static"]["AccessKeyId"] == "AKIA-STATIC-SENTINEL"
    assert bridge.PENDING["portal"] is pending and dict(pending) == pending_before
    assert bridge.read_state() == state_before

    profiles_after = json.loads((await jp_fetch(*AUTH, "profiles")).body)
    assert handlers._asleep is False
    assert handlers._renewal_callback is not None and handlers._renewal_callback.is_running()
    assert profiles_after == profiles_before
    for name in ("portal", "saml", "static"):
        token_after = json.loads((await jp_fetch(
            *AUTH, "token", params={"profile": name},
            headers={"X-AWS-Bridge-Token": "1"})).body)
        assert token_after == tokens_before[name]
    device_after = json.loads((await jp_fetch(
        *AUTH, "portal-device", params={"profile": "portal"})).body)
    assert device_after == device_before
    assert bridge.PENDING["portal"] is pending and dict(pending) == pending_before
    assert bridge.TOKENS["portal"] == ("PORTAL-TOKEN-SENTINEL", "eu-north-1")
    assert bridge.SESSIONS["saml"]["AccessKeyId"] == "AKIA-SAML-SENTINEL"
    assert bridge.STATIC_KEYS["static"]["AccessKeyId"] == "AKIA-STATIC-SENTINEL"
    assert bridge.read_state() == state_before
    _leave_clean(handlers)


async def test_woken_bridge_renews_on_next_tick_and_stays_on(jp_fetch, monkeypatch):
    """ACC-AUTH-571-WAKE-RENEW."""
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch(*AUTH, "profiles")
    with handlers._idle_lock:
        handlers._last_activity = time.monotonic() - handlers.IDLE_OFF_S
    assert handlers.idle_sweep() is True
    assert handlers._asleep is True and handlers._renewal_callback is None

    await jp_fetch(*AUTH, "profiles")
    assert handlers._asleep is False
    callback = handlers._renewal_callback
    assert callback is not None and callback.is_running()

    renewed = []
    monkeypatch.setattr(handlers, "run_renew_tick", lambda: renewed.append(True))
    await handlers._renewal_tick()

    assert renewed == [True]
    assert handlers._asleep is False
    assert handlers._renewal_callback is callback and callback.is_running()
    _leave_clean(handlers)
