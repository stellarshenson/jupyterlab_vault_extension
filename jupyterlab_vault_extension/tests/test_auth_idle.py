"""The authentication bridge turns off after 10 minutes without an auth route request."""

import json
import time

import pytest

from .auth_support import auth_env

AUTH = ("jupyterlab-vault-extension", "auth")


@pytest.fixture(autouse=True)
def reset_idle_state():
    from jupyterlab_vault_extension.auth import handlers

    with handlers._idle_lock:
        handlers._asleep = False
        handlers._last_activity = None
    yield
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
