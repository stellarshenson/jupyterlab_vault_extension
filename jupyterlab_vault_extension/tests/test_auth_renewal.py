"""The renewal tick and its server lifecycle (ACC-AUTH-475)."""

import inspect
import json
import threading

import pytest

from .auth_support import (auth_env, iso, portal_section, profile_sections, saml_section,
                           static_section, write_config, write_state)


def portal_state(**fields):
    entry = {"token": True, "auto_renew": True, "expires": iso(15 * 60), "issued": iso(-60),
             "sso_region": "eu-north-1"}
    entry.update(fields)
    return entry


def test_renewal_tick_renews_profile_expiring_in_15_minutes(monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(portal_section("due"), portal_section("later")))
    write_state({
        "due": portal_state(expires=iso(15 * 60)),
        "later": portal_state(expires=iso(20 * 60)),
    })
    calls = []
    monkeypatch.setattr(bridge, "renew", lambda name, last: calls.append((name, dict(last))))
    bridge.renew_tick()
    assert [name for name, _ in calls] == ["due"]
    assert calls[0][1]["token"] is True


def test_renewal_tick_uses_the_17_minute_window(monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(portal_section("inside"), portal_section("outside")))
    write_state({"inside": portal_state(expires=iso(17 * 60 - 5)),
                 "outside": portal_state(expires=iso(17 * 60 + 5))})
    calls = []
    monkeypatch.setattr(bridge, "renew", lambda name, last: calls.append(name))
    bridge.renew_tick()
    assert calls == ["inside"]


def test_renewal_tick_skips_not_started_broken_and_other_methods(monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(
        portal_section("auto-off"), portal_section("not-started"),
        portal_section("wrong-method"), saml_section("saml"), portal_section("static")))
    write_state({
        "auto-off": portal_state(auto_renew=False, expires=iso(5 * 60)),
        "not-started": portal_state(token=False, auto_renew=True, expires=iso(5 * 60)),
        "wrong-method": portal_state(method="static-vault", expires=iso(5 * 60)),
        "saml": {"auto_renew": True, "expires": iso(5 * 60)},
        "static": {"added": True, "method": "static-vault", "cache_token": True,
                   "expires": iso(5 * 60)},
    })
    renewed, filled = [], []
    monkeypatch.setattr(bridge, "renew", lambda name, last: renewed.append(name))
    monkeypatch.setattr(bridge, "fill_cache", lambda name: filled.append(name))
    monkeypatch.setattr(bridge, "vault_unlocked", lambda: True)
    bridge.renew_tick()
    assert renewed == []
    assert filled == []


def test_renewal_tick_cache_top_up_obeys_the_vault_lock(monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(portal_section("portal"), static_section("static")))
    write_state({
        "portal": portal_state(auto_renew=False, expires=iso(3600), cache_token=True,
                               token_cached=False),
        "static": {"added": True, "method": "static-vault", "cache_token": True,
                   "expires": iso(3600)},
    })
    filled = []
    unlocked = [False]
    monkeypatch.setattr(bridge, "vault_unlocked", lambda: unlocked[0])
    monkeypatch.setattr(bridge, "fill_cache", lambda name: filled.append(name))
    bridge.RENEWAL["portal"] = {"state": "failed", "error": "stale"}
    bridge.renew_tick()
    assert filled == []
    assert "portal" in bridge.RENEWAL

    unlocked[0] = True
    bridge.renew_tick()
    assert filled == ["portal", "static"]
    assert "portal" not in bridge.RENEWAL


def test_renewal_tick_locked_vault_records_locked_and_counts_it(monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    write_config(profile_sections(portal_section("locked")))
    write_state({"locked": portal_state(cache_token=False, expires=iso(15 * 60))})
    monkeypatch.setattr(bridge, "vault_unlocked", lambda: False)
    monkeypatch.setattr(bridge, "_unlock_vault", lambda profile: False)
    monkeypatch.setattr(bridge.helper, "role_credentials",
                        lambda *args: pytest.fail("a locked vault has no token to use"))

    bridge.renew_tick()

    assert bridge.RENEWAL["locked"]["state"] == "locked"
    counts = json.loads(open(bridge._usage_file()).read())
    today = next(iter(counts["days"]))
    assert counts["days"][today] == {"background renew portal-token vault-locked": 1}


def test_renewal_tick_survives_a_broken_config_and_renews_after_repair(monkeypatch):
    from jupyterlab_vault_extension.auth import bridge

    good = profile_sections(portal_section("portal"))
    write_config("aws_secret_access_key = FAKE-SECRET\n" + good)
    write_state({"portal": portal_state()})
    renewed = []
    monkeypatch.setattr(bridge, "renew", lambda name, last: renewed.append(name))

    bridge.renew_tick()
    assert renewed == []
    log_text = open(bridge._log_path()).read()
    assert "WARNING renewal check skipped: MissingSectionHeaderError" in log_text
    assert "FAKE-SECRET" not in log_text

    write_config(good)
    bridge.renew_tick()
    assert renewed == ["portal"]


def test_renewal_tick_is_one_pass_not_a_forever_loop():
    from jupyterlab_vault_extension.auth import bridge

    source = inspect.getsource(bridge.renew_tick)
    assert "while True" not in source
    assert "time.sleep" not in source
    assert not hasattr(bridge, "renew_loop")


async def test_renewal_callback_starts_with_extension_and_stops(jp_fetch):
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch("jupyterlab-vault-extension", "auth", "profiles")
    callback = handlers._renewal_callback
    assert callback is not None and callback.is_running()
    assert callback.callback_time == handlers.RENEW_INTERVAL_MS == 60_000

    handlers.stop_renewal_loop()
    assert not callback.is_running()
    handlers.start_renewal_loop()
    assert handlers._renewal_callback.is_running()


async def test_renewal_tick_runs_in_a_worker_thread(jp_fetch, monkeypatch):
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch("jupyterlab-vault-extension", "auth", "profiles")
    seen = []
    monkeypatch.setattr(handlers, "run_renew_tick", lambda: seen.append(threading.get_ident()))
    await handlers._renewal_tick()
    assert seen and seen[0] != threading.get_ident()


async def test_stopping_the_server_stops_the_renewal_loop(jp_fetch):
    from traitlets import Bool, HasTraits

    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch("jupyterlab-vault-extension", "auth", "profiles")
    handlers.stop_renewal_loop()

    class App(HasTraits):
        _stopping = Bool(False)

    app = App()
    handlers.start_renewal_loop(app)
    assert handlers._renewal_callback.is_running()
    app._stopping = True
    assert handlers._renewal_callback is None


async def test_unload_hook_stops_the_renewal_loop(jp_fetch, jp_serverapp):
    import jupyterlab_vault_extension as extension
    from jupyterlab_vault_extension.auth import handlers

    await jp_fetch("jupyterlab-vault-extension", "auth", "profiles")
    assert handlers._renewal_callback.is_running()
    extension._unload_jupyter_server_extension(jp_serverapp)
    assert handlers._renewal_callback is None
