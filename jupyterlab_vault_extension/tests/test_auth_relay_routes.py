"""The relay routes inside the Jupyter server: state, start, answer, wait, guards and token."""

import base64
import json
import threading
from pathlib import Path

import pytest
import tornado.httpclient
from jupyter_server.utils import url_path_join

from .auth_support import auth_env
from .test_auth_relay_engine import IDP, SAML, SAML_BODY, Callback, sign_in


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


@pytest.fixture(autouse=True)
def clean_relay():
    from jupyterlab_vault_extension.auth import relay

    def clear():
        for view in relay.VIEWS:
            session = relay.engine.active(view)
            if session is not None:
                relay.stop(session)

    clear()
    yield
    clear()


async def start(jp_fetch, view, **fields):
    state = await post_json(jp_fetch, "relay-start", {"view": view, **fields})
    assert state["active"] is True and state["token"]
    return state


# ---- state and start ----

async def test_relay_state_is_idle_before_start(jp_fetch):
    for view in ("saml", "oauth"):
        state = await get_json(jp_fetch, "relay-state", params={"view": view})
        assert state == {"active": False, "kind": view, "mode": "", "name": "", "status": "waiting",
                         "address": "", "returns": "", "result": "", "resets": 0,
                         "opened": False, "token": ""}
    for params in ({}, {"view": "other"}):
        code, data, _ = await fails(jp_fetch, "relay-state", method="GET", params=params)
        assert code == 400 and data["error"]


async def test_relay_start_shows_saml_address_and_refuses_another(jp_fetch):
    state = await start(jp_fetch, "saml", mode="saml", name="auth-relay saml",
                        address="https://idp.test/saml")
    assert state["kind"] == "saml" and state["mode"] == "saml"
    assert state["name"] == "auth-relay saml" and state["status"] == "ready"
    assert state["address"] == "https://idp.test/saml" and state["returns"] == ""
    assert state["opened"] is False
    assert await get_json(jp_fetch, "relay-state", params={"view": "saml"}) == state
    code, data, _ = await fails(jp_fetch, "relay-start", {
        "view": "saml", "mode": "saml", "name": "second", "address": "https://idp.test/other"})
    assert code == 400 and "already running" in data["error"]
    token = state["token"]
    for action in ("relay-sign-in", "relay-address"):
        code, data, _ = await fails(jp_fetch, action, {
            "view": "saml", "text": "https://idp.test/other"},
            headers={"X-Auth-Relay-Token": token})
        assert code == 400 and data["error"] == "This command has its sign-in address."
    same = await post_json(jp_fetch, "relay-sign-in",
                           {"view": "saml", "text": "https://idp.test/saml"},
                           headers={"X-Auth-Relay-Token": token})
    assert same["opened"] is True and same["status"] == "ready"
    assert (await get_json(jp_fetch, "relay-state", params={"view": "saml"}))["opened"] is True


async def test_relay_start_view_and_mode_errors_are_400(jp_fetch):
    cases = (
        ({"mode": "saml", "name": "", "address": "https://idp.test/saml"}, "view is required"),
        ({"view": "other", "mode": "saml", "name": "", "address": "https://idp.test/saml"},
         "view must be saml or oauth"),
        ({"view": "saml", "mode": "run-any", "name": "", "address": "https://idp.test/saml"},
         "SAML view runs in saml mode"),
        ({"view": "oauth", "mode": "", "name": "", "address": ""}, "OAuth view mode"),
        ({"view": "oauth", "mode": "oauth", "name": "", "address": "https://idp.test/no-redirect"},
         "complete address"),
        ({"view": "saml", "mode": "saml", "name": "", "address": "http://example.com/a"}, "https://"),
        ({"view": "oauth", "mode": "run-any", "name": 5, "address": ""}, "must be strings"),
    )
    for body, needle in cases:
        code, data, _ = await fails(jp_fetch, "relay-start", body)
        assert code == 400 and needle in data["error"], (body, data)
    assert (await get_json(jp_fetch, "relay-state", params={"view": "saml"}))["active"] is False
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["active"] is False


async def test_relay_start_uses_chosen_token_and_refuses_bad_ones(jp_fetch):
    chosen = "R1" * 16
    for bad in ("short", "k" * 31, "k" * 129, "k" * 31 + "!", "k" * 31 + "."):
        code, data, _ = await fails(jp_fetch, "relay-start", {
            "view": "oauth", "mode": "run-any", "name": "", "address": "", "token": bad})
        assert code == 400 and data["error"]
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["active"] is False
    state = await post_json(jp_fetch, "relay-start", {
        "view": "oauth", "mode": "run-any", "name": "", "address": "", "token": chosen})
    assert state["active"] is True and state["token"] == chosen
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["token"] == chosen
    await post_json(jp_fetch, "relay-stop", {"view": "oauth"},
                    headers={"X-Auth-Relay-Token": chosen})
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["active"] is False


async def test_relay_stop_and_start_orders_leave_the_view_inactive(jp_fetch):
    token = "R2" * 16
    stopped = await post_json(jp_fetch, "relay-stop", {"view": "oauth"},
                              headers={"X-Auth-Relay-Token": token})
    assert stopped["active"] is False
    code, data, _ = await fails(jp_fetch, "relay-start", {
        "view": "oauth", "mode": "run-any", "name": "", "address": "", "token": token})
    assert code == 400 and data["error"]
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["active"] is False

    token = "R3" * 16
    state = await post_json(jp_fetch, "relay-start", {
        "view": "oauth", "mode": "run-any", "name": "", "address": "", "token": token})
    assert state["active"] is True and state["token"] == token
    stopped = await post_json(jp_fetch, "relay-stop", {"view": "oauth"},
                              headers={"X-Auth-Relay-Token": token})
    assert stopped["active"] is False
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["active"] is False


async def test_relay_stop_wrong_token_on_active_session_changes_nothing(jp_fetch):
    token, other = "R4" * 16, "R5" * 16
    await post_json(jp_fetch, "relay-start", {
        "view": "oauth", "mode": "run-any", "name": "", "address": "", "token": token})
    for bad in (other, "wrong", ""):
        code, data, _ = await fails(jp_fetch, "relay-stop", {"view": "oauth"},
                                    headers={"X-Auth-Relay-Token": bad})
        assert code == 403 and data["error"] == "This page belongs to an earlier command. Open the page of this one."
    state = await get_json(jp_fetch, "relay-state", params={"view": "oauth"})
    assert state["active"] is True and state["token"]
    await post_json(jp_fetch, "relay-stop", {"view": "oauth"},
                    headers={"X-Auth-Relay-Token": state["token"]})
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["active"] is False


# ---- answers and waiting ----

async def test_relay_saml_answer_refusal_leaves_waiting_and_delivers(jp_fetch):
    state = await start(jp_fetch, "saml", mode="saml", name="auth-relay saml",
                        address="https://idp.test/saml")
    token = state["token"]
    for bad in ("nonsense", base64.b64encode(b"<Assertion/>").decode()):
        code, data, _ = await fails(jp_fetch, "relay-answer", {"view": "saml", "text": bad},
                                    headers={"X-Auth-Relay-Token": token})
        assert code == 400 and data["error"] == "This is not a SAML response."
    assert (await get_json(jp_fetch, "relay-state", params={"view": "saml"}))["status"] == "ready"
    waited = await get_json(jp_fetch, "relay-wait", headers={"X-Auth-Relay-Token": token},
                            params={"view": "saml", "timeout": "0.05"})
    assert waited["timed_out"] is True and waited["answer"] is None and waited["status"] == "ready"
    delivered = await post_json(jp_fetch, "relay-answer", {"view": "saml", "text": SAML_BODY},
                                headers={"X-Auth-Relay-Token": token})
    assert delivered["status"] == "delivered"
    assert SAML[:40] not in json.dumps(delivered) and "RELAYMARK" not in json.dumps(delivered)
    collected = await get_json(jp_fetch, "relay-wait", headers={"X-Auth-Relay-Token": token},
                               params={"view": "saml"})
    assert collected["status"] == "delivered" and collected["timed_out"] is False
    assert collected["answer"] == SAML and collected["relay_state"] == "RELAYMARK a+b"
    idle = await get_json(jp_fetch, "relay-state", params={"view": "saml"})
    assert idle["active"] is False and idle["address"] == ""


async def test_relay_oauth_run_delivers_and_resets_for_the_next_address(jp_fetch):
    with Callback() as cb:
        state = await start(jp_fetch, "oauth", mode="run-any", name="")
        token = state["token"]
        assert state["status"] == "waiting" and state["returns"] == ""
        address = sign_in(cb.url, "S1")
        ready = await post_json(jp_fetch, "relay-address", {"view": "oauth", "text": address},
                                headers={"X-Auth-Relay-Token": token})
        assert ready["status"] == "ready" and ready["returns"] == cb.url
        assert ready["address"] == address
        code, data, _ = await fails(jp_fetch, "relay-answer", {
            "view": "oauth", "text": cb.url + "?code=c&state=S2"},
            headers={"X-Auth-Relay-Token": token})
        assert code == 400 and "another sign-in" in data["error"]
        assert cb.requests == []
        assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["status"] == "ready"
        answer = cb.url + "?code=a%2Fb+c&state=S1"
        delivered = await post_json(jp_fetch, "relay-answer", {"view": "oauth", "text": answer},
                                    headers={"X-Auth-Relay-Token": token})
        assert delivered["status"] == "delivered" and delivered["result"] == ""
        assert answer not in json.dumps(delivered)
        assert cb.requests == ["/auth/callback?code=a%2Fb+c&state=S1", "/success?t=TOKENMARK"]
        opened = await post_json(jp_fetch, "relay-sign-in",
                                 {"view": "oauth", "text": sign_in(cb.url, "S2")},
                                 headers={"X-Auth-Relay-Token": token})
        assert opened["status"] == "ready" and opened["opened"] is True
        second = await post_json(jp_fetch, "relay-answer", {
            "view": "oauth", "text": cb.url + "?code=c&state=S2"},
            headers={"X-Auth-Relay-Token": token})
        assert second["status"] == "delivered"
        assert cb.requests[-2:] == ["/auth/callback?code=c&state=S2", "/success?t=TOKENMARK"]
        reset = await post_json(jp_fetch, "relay-reset", {"view": "oauth"},
                                headers={"X-Auth-Relay-Token": token})
        assert reset["status"] == "waiting" and reset["address"] == "" and reset["resets"] == 1
        stopped = await post_json(jp_fetch, "relay-stop", {"view": "oauth"},
                                  headers={"X-Auth-Relay-Token": token})
        assert stopped["active"] is False and stopped["token"] == ""
        assert await get_json(jp_fetch, "relay-state", params={"view": "oauth"}) == stopped


async def test_relay_oauth_command_collects_returned_address(jp_fetch):
    address = sign_in("https://app.test/cb", "S1")
    state = await start(jp_fetch, "oauth", mode="oauth", name="auth-relay oauth", address=address)
    token = state["token"]
    assert state["status"] == "ready" and state["returns"] == "https://app.test/cb"
    assert state["address"] == address
    code, data, _ = await fails(jp_fetch, "relay-answer", {
        "view": "oauth", "text": "https://app.test/cb?code=c&state=S2"},
        headers={"X-Auth-Relay-Token": token})
    assert code == 400
    assert data["error"] == "This answer belongs to another sign-in. Sign in again from this page."
    answer = "https://app.test/cb?code=c&state=S1"
    delivered = await post_json(jp_fetch, "relay-answer", {"view": "oauth", "text": answer},
                                headers={"X-Auth-Relay-Token": token})
    assert delivered["status"] == "delivered"
    collected = await get_json(jp_fetch, "relay-wait", headers={"X-Auth-Relay-Token": token},
                               params={"view": "oauth"})
    assert collected["answer"] == answer and collected["relay_state"] == ""
    assert collected["kind"] == "oauth" and collected["mode"] == "oauth"
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["active"] is False


async def test_relay_wait_timeout_stop_and_missing_session(jp_fetch):
    state = await start(jp_fetch, "oauth", mode="oauth", name="auth-relay oauth",
                        address=sign_in("https://app.test/cb"))
    token = state["token"]
    timed = await get_json(jp_fetch, "relay-wait", params={"view": "oauth", "timeout": "0.05"},
                           headers={"X-Auth-Relay-Token": token})
    assert timed["timed_out"] is True and timed["answer"] is None and timed["status"] == "ready"
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["active"] is True
    for timeout in ("-1", "soon"):
        code, _, _ = await fails(jp_fetch, "relay-wait", method="GET",
                                 params={"view": "oauth", "timeout": timeout},
                                 headers={"X-Auth-Relay-Token": token})
        assert code == 400
    stopped = await post_json(jp_fetch, "relay-stop", {"view": "oauth"},
                              headers={"X-Auth-Relay-Token": token})
    assert stopped["active"] is False and stopped["token"] == ""
    assert await get_json(jp_fetch, "relay-state", params={"view": "oauth"}) == stopped
    code, data, _ = await fails(jp_fetch, "relay-wait", method="GET", params={"view": "oauth"},
                                headers={"X-Auth-Relay-Token": token})
    assert code == 404 and data["error"] == "no active sign-in in this view"
    again = await post_json(jp_fetch, "relay-stop", {"view": "oauth"},
                            headers={"X-Auth-Relay-Token": "stale" * 7})
    assert again["active"] is False
    await start(jp_fetch, "oauth", mode="run-any", name="")
    code, _, _ = await fails(jp_fetch, "relay-start", {"view": "oauth", "mode": "run-any", "name": ""})
    assert code == 400


async def test_relay_views_share_the_same_engine_functions(jp_fetch, monkeypatch):
    from jupyterlab_vault_extension.auth import handlers, relay

    calls = []
    original_start = relay.engine.start
    original_answer = relay.engine.answer
    original_state = relay.engine.state

    def spy_start(kind, mode="", name="", address="", token=None):
        calls.append(("start", kind, mode))
        if token is None:
            return original_start(kind, mode, name, address)
        return original_start(kind, mode, name, address, token=token)

    def spy_answer(view, text, token=None):
        calls.append(("answer", view))
        return original_answer(view, text, token=token)

    def spy_state(view):
        calls.append(("state", view))
        return original_state(view)

    monkeypatch.setattr(relay.engine, "start", spy_start)
    monkeypatch.setattr(relay.engine, "answer", spy_answer)
    monkeypatch.setattr(relay.engine, "state", spy_state)
    saml = await start(jp_fetch, "saml", mode="saml", name="s", address="https://idp.test/saml")
    oauth = await start(jp_fetch, "oauth", mode="oauth", name="o", address=sign_in("https://app.test/cb"))
    await post_json(jp_fetch, "relay-answer", {"view": "saml", "text": SAML_BODY},
                    headers={"X-Auth-Relay-Token": saml["token"]})
    await post_json(jp_fetch, "relay-answer", {
        "view": "oauth", "text": "https://app.test/cb?code=c&state=S1"},
        headers={"X-Auth-Relay-Token": oauth["token"]})
    assert ("start", "saml", "saml") in calls and ("start", "oauth", "oauth") in calls
    assert ("answer", "saml") in calls and ("answer", "oauth") in calls
    assert handlers.relay is relay and isinstance(relay.engine, relay.RelayEngine)


# ---- guards and tokens ----

async def test_relay_address_route_requires_jupyter_authentication_and_token(
        jp_fetch, http_server_client, jp_serverapp, jp_base_url):
    state = await start(jp_fetch, "oauth", mode="run-any", name="")
    token = state["token"]
    path = auth_path(jp_base_url, "relay-address")
    body = json.dumps({"view": "oauth", "text": sign_in("http://localhost:1455/auth/callback")})
    # ACC-AUTH-471 has no exemption for the hook's address route.
    with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
        await http_server_client.fetch(path, method="POST", body=body, headers={
            "Content-Type": "application/json", "X-Auth-Relay-Token": token})
    assert exc.value.code == 403
    assert isinstance(json.loads(exc.value.response.body), dict)
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["status"] == "waiting"
    refusal = "This page belongs to an earlier command. Open the page of this one."
    for headers in ({}, {"X-Auth-Relay-Token": ""}, {"X-Auth-Relay-Token": "wrong"}):
        code, data, _ = await fails(jp_fetch, "relay-address", {
            "view": "oauth", "text": sign_in("http://localhost:1455/auth/callback")}, headers=headers)
        assert code == 403 and data["error"] == refusal
    for action, payload in (
            ("relay-answer", {"view": "oauth",
                              "text": "http://localhost:1455/auth/callback?code=c&state=S1"}),
            ("relay-sign-in", {"view": "oauth", "text": sign_in()}),
            ("relay-reset", {"view": "oauth"}),
            ("relay-stop", {"view": "oauth"})):
        code, data, _ = await fails(jp_fetch, action, payload,
                                    headers={"X-Auth-Relay-Token": "wrong"})
        assert code == 403 and data["error"] == refusal, action
    code, _, _ = await fails(jp_fetch, "relay-wait", method="GET",
                             params={"view": "oauth", "timeout": "0"},
                             headers={"X-Auth-Relay-Token": "wrong"})
    assert code == 403
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["status"] == "waiting"
    ok = await post_json(jp_fetch, "relay-address", {
        "view": "oauth", "text": sign_in("http://localhost:1455/auth/callback")},
        headers={"X-Auth-Relay-Token": token})
    assert ok["status"] == "ready"


async def test_relay_address_accepts_hook_body_without_view(jp_fetch):
    oauth = await start(jp_fetch, "oauth", mode="run-any", name="")
    address = sign_in("http://localhost:1455/auth/callback")
    ready = await post_json(jp_fetch, "relay-address", {"text": address},
                            headers={"X-Auth-Relay-Token": oauth["token"]})
    assert ready["status"] == "ready" and ready["address"] == address
    refusal = "This page belongs to an earlier command. Open the page of this one."
    code, data, _ = await fails(jp_fetch, "relay-address", {"text": address},
                                headers={"X-Auth-Relay-Token": "wrong"})
    assert code == 403 and data["error"] == refusal
    saml = await start(jp_fetch, "saml", mode="saml", name="s", address="https://idp.test/saml")
    code, data, _ = await fails(jp_fetch, "relay-address", {"text": "https://idp.test/other"},
                                headers={"X-Auth-Relay-Token": saml["token"]})
    assert code == 400 and data["error"] == "This command has its sign-in address."
    assert (await get_json(jp_fetch, "relay-state", params={"view": "oauth"}))["address"] == address
    await post_json(jp_fetch, "relay-stop", {"view": "oauth"},
                    headers={"X-Auth-Relay-Token": oauth["token"]})
    await post_json(jp_fetch, "relay-stop", {"view": "saml"},
                    headers={"X-Auth-Relay-Token": saml["token"]})
    code, data, _ = await fails(jp_fetch, "relay-address", {"text": address},
                                headers={"X-Auth-Relay-Token": oauth["token"]})
    assert code == 400 and data["error"] == "There is no active sign-in in this view."


async def test_relay_new_post_routes_require_xsrf_and_json_content_type(
        jp_fetch, http_server_client, jp_serverapp, jp_base_url):
    from jupyterlab_vault_extension.auth import handlers

    state = await start(jp_fetch, "oauth", mode="run-any", name="")
    token = state["token"]
    address = sign_in("http://localhost:1455/auth/callback")
    bodies = {
        "relay-start": {"view": "oauth", "mode": "run-any", "name": "", "address": ""},
        "relay-stop": {"view": "oauth"},
        "relay-address": {"view": "oauth", "text": address},
        "relay-sign-in": {"view": "oauth", "text": address},
        "relay-answer": {"view": "oauth", "text": "http://localhost:1455/auth/callback?code=c&state=S1"},
        "relay-reset": {"view": "oauth"},
    }
    before = await get_json(jp_fetch, "relay-state", params={"view": "oauth"})
    assert set(bodies) == set(handlers.RELAY_POST_ACTIONS)
    for action in handlers.RELAY_POST_ACTIONS:
        for headers in ({"Content-Type": "text/plain"},
                        {"Content-Type": "application/x-www-form-urlencoded"}, None):
            extra = dict(headers or {})
            extra["X-Auth-Relay-Token"] = token
            with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
                await jp_fetch("jupyterlab-vault-extension", "auth", action, method="POST",
                               body=json.dumps(bodies[action]), headers=extra)
            assert exc.value.code == 403, (action, headers)
            assert json.loads(exc.value.response.body) == {
                "error": "Content-Type must be application/json"}
    assert await get_json(jp_fetch, "relay-state", params={"view": "oauth"}) == before

    cookie = await login_cookie(http_server_client, jp_serverapp, jp_base_url)
    for action in handlers.RELAY_POST_ACTIONS:
        path = auth_path(jp_base_url, action)
        body = json.dumps(bodies[action])
        for headers in ({"Cookie": cookie, "Content-Type": "application/json"},
                        {"Cookie": f"{cookie}; _xsrf=x", "X-XSRFToken": "wrong-value",
                         "Content-Type": "application/json"}):
            with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
                await http_server_client.fetch(path, method="POST", body=body, headers=headers)
            assert exc.value.code == 403, action
    assert await get_json(jp_fetch, "relay-state", params={"view": "oauth"}) == before

    # Cookie auth with matching _xsrf and the relay token passes and changes the session.
    ok = await http_server_client.fetch(
        auth_path(jp_base_url, "relay-address"), method="POST",
        body=json.dumps({"view": "oauth", "text": address}),
        headers={"Cookie": f"{cookie}; _xsrf=x", "X-XSRFToken": "x",
                 "Content-Type": "application/json", "X-Auth-Relay-Token": token})
    assert ok.code == 200 and json.loads(ok.body)["status"] == "ready"


# ---- memory only and worker threads ----

async def test_relay_answer_text_is_not_logged_or_returned_in_state(jp_fetch, monkeypatch):
    from jupyterlab_vault_extension.auth import bridge, relay

    log_path = Path(bridge._log_path())
    with Callback() as cb:
        state = await start(jp_fetch, "oauth", mode="run-any", name="")
        token = state["token"]
        await post_json(jp_fetch, "relay-address", {"view": "oauth", "text": sign_in(cb.url, "S1")},
                        headers={"X-Auth-Relay-Token": token})
        answer = cb.url + "?code=CODEMARK&state=S1"
        delivered = await post_json(jp_fetch, "relay-answer", {"view": "oauth", "text": answer},
                                    headers={"X-Auth-Relay-Token": token})
        assert delivered["status"] == "delivered"
        assert "CODEMARK" not in json.dumps(delivered)
        current = await get_json(jp_fetch, "relay-state", params={"view": "oauth"})
        assert "CODEMARK" not in json.dumps(current)
        log_text = log_path.read_text() if log_path.exists() else ""
        assert "CODEMARK" not in log_text
        await post_json(jp_fetch, "relay-reset", {"view": "oauth"},
                        headers={"X-Auth-Relay-Token": token})
        await post_json(jp_fetch, "relay-address", {"view": "oauth", "text": sign_in(cb.url, "S2")},
                        headers={"X-Auth-Relay-Token": token})

        def boom(address, answer):
            raise RuntimeError("SECRET-TOKENMARK")

        monkeypatch.setattr(relay, "deliver", boom)
        code, data, _ = await fails(jp_fetch, "relay-answer", {
            "view": "oauth", "text": cb.url + "?code=TOKENMARK&state=S2"},
            headers={"X-Auth-Relay-Token": token})
        assert code == 500 and data == {"error": "internal error"}
        monkeypatch.undo()
        code, data, _ = await fails(jp_fetch, "relay-answer", {
            "view": "oauth", "text": "SECRET-NOT-AN-ADDRESS"},
            headers={"X-Auth-Relay-Token": token})
        assert code == 400 and data["error"] == "This is not a complete address."
        log_text = log_path.read_text()
        assert "SECRET-TOKENMARK" not in log_text and "TOKENMARK" not in log_text
        assert "SECRET-NOT-AN-ADDRESS" not in log_text
        assert "POST /relay-answer failed: RuntimeError" in log_text
        assert "POST /relay-answer failed: This is not a complete address." in log_text
        assert "request 127.0.0.1 POST" in log_text


async def test_relay_saml_answer_is_not_logged(jp_fetch):
    from jupyterlab_vault_extension.auth import bridge

    state = await start(jp_fetch, "saml", mode="saml", name="s", address="https://idp.test/saml")
    token = state["token"]
    delivered = await post_json(jp_fetch, "relay-answer", {"view": "saml", "text": SAML_BODY},
                                headers={"X-Auth-Relay-Token": token})
    assert delivered["status"] == "delivered"
    assert SAML[:40] not in json.dumps(delivered) and "RELAYMARK" not in json.dumps(delivered)
    collected = await get_json(jp_fetch, "relay-wait", headers={"X-Auth-Relay-Token": token},
                               params={"view": "saml"})
    assert collected["answer"] == SAML and collected["relay_state"] == "RELAYMARK a+b"
    log_path = Path(bridge._log_path())
    log_text = log_path.read_text() if log_path.exists() else ""
    assert SAML[:40] not in log_text and "RELAYMARK" not in log_text
    assert SAML[:40] not in json.dumps(
        await get_json(jp_fetch, "relay-state", params={"view": "saml"}))


async def test_relay_blocking_delivery_runs_in_a_worker_thread(jp_fetch, monkeypatch):
    from jupyterlab_vault_extension.auth import relay

    seen = []

    def slow(address, answer):
        seen.append(threading.get_ident())
        return 200

    monkeypatch.setattr(relay, "deliver", slow)
    state = await start(jp_fetch, "oauth", mode="run-any", name="")
    token = state["token"]
    await post_json(jp_fetch, "relay-address", {
        "view": "oauth", "text": sign_in("http://localhost:1455/auth/callback")},
        headers={"X-Auth-Relay-Token": token})
    delivered = await post_json(jp_fetch, "relay-answer", {
        "view": "oauth", "text": "http://localhost:1455/auth/callback?code=c&state=S1"},
        headers={"X-Auth-Relay-Token": token})
    assert delivered["status"] == "delivered"
    assert seen and seen[0] != threading.get_ident()
