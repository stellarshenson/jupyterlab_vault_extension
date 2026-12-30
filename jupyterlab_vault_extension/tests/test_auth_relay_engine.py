"""The shared relay engine: validation, delivery, session states and the in-memory answer."""

import base64
import contextlib
import http.server
import json
import os
import threading
import time
import urllib.parse
from pathlib import Path

import pytest

from jupyterlab_vault_extension.auth import relay

IDP = "https://idp.test/authorize"
SAML_XML = b'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="SAMLMARK">a?b>c~~</samlp:Response>'
SAML = base64.b64encode(SAML_XML).decode()
SAML_BODY = urllib.parse.urlencode({"SAMLResponse": SAML, "RelayState": "RELAYMARK a+b"})


def sign_in(redirect="http://localhost:1455/auth/callback", state="S1"):
    return IDP + "?" + urllib.parse.urlencode({"redirect_uri": redirect, "state": state})


class Callback:
    """A fake localhost tool callback on an ephemeral port; records every request path."""

    def __init__(self, reply=None):
        self.requests = []
        self.reply = reply or self.default_reply
        self.server = None

    @staticmethod
    def default_reply(path):
        if "error=" in path:
            return 400, None
        if path.startswith("/success"):
            return 200, None
        return 302, "/success?t=TOKENMARK"

    def __enter__(self):
        requests, reply = self.requests, self.reply

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                status, location = reply(self.path)
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    @property
    def port(self):
        return self.server.server_address[1]

    @property
    def url(self):
        return f"http://localhost:{self.port}/auth/callback"


@pytest.fixture(autouse=True)
def clean_relay_engine():
    def clear():
        for view in relay.VIEWS:
            session = relay.engine.active(view)
            if session is not None:
                relay.stop(session)

    clear()
    yield
    clear()


# ---- validation helpers ----

def test_only_https_or_localhost_addresses():
    for good in (IDP, "http://localhost:9/a", "http://127.0.0.1/a", "http://[::1]:9/a"):
        assert relay.sign_in_address(good) == good
    assert relay.sign_in_address(" https://idp.test/a?b=\n c ") == "https://idp.test/a?b=c"
    for bad in ("javascript:alert(1)", "http://example.com/a", "http://localhost.example.com/",
                "data:text/html,x", "file:///etc/passwd", "https://", "//idp.test/a", "",
                "https://idp.test:x/", "https://idp.test/\x00", "https://<host>/authorize"):
        with pytest.raises(ValueError):
            relay.sign_in_address(bad)


def test_answer_must_match_the_caught_address():
    ok = "http://127.0.0.1:1455/auth/callback?code=c&state=S1"
    assert relay.check_answer(sign_in(), ok) == ok
    for bad in ("http://localhost:1455/auth/callback?code=c&state=S2",
                "http://localhost:1455/auth/callback?code=c",
                "http://localhost:1455/auth/callback?code=c&state=S2&state=S1",
                "http://localhost:1456/auth/callback?code=c&state=S1",
                "http://localhost:1455/other?code=c&state=S1",
                "http://example.com:1455/auth/callback?code=c&state=S1",
                "https://localhost:1455/auth/callback?state=S1",
                "http://localhost:x/auth/callback", "nonsense", ""):
        with pytest.raises(ValueError) as e:
            relay.check_answer(sign_in(), bad)
        assert "state=" not in str(e.value) and "code=" not in str(e.value)
    with pytest.raises(ValueError) as e:
        relay.check_answer(sign_in("http://localhost:1455/cb?state=S1"), "http://localhost:1455/other")
    assert str(e.value).endswith("it must start with http://localhost:1455/cb")
    away = "https://app.test/cb?code=c&state=S1"
    assert relay.check_answer(sign_in("https://app.test/cb"), away) == away


def test_localhost_aliases_count_as_one_host():
    address = sign_in("http://localhost:1455/auth/callback", "S1")
    for host in ("localhost", "127.0.0.1", "[::1]"):
        answer = f"http://{host}:1455/auth/callback?code=c&state=S1"
        assert relay.check_answer(address, answer) == answer
    with pytest.raises(ValueError):
        relay.check_answer(address, "http://127.0.0.1:1455/auth/callback?code=c&state=S2")
    with pytest.raises(ValueError):
        relay.check_answer(address, "http://127.0.0.1:1455/auth/callback?code=c")


def test_redirect_place_has_scheme_host_port_and_path():
    parts = urllib.parse.urlsplit("http://127.0.0.1:9/a/b?x=1")
    assert relay._place(parts) == ("http", "localhost", 9, "/a/b")
    for other in ("https://localhost:9/a/b", "http://localhost:10/a/b"):
        assert relay._place(urllib.parse.urlsplit(other))[:3] != relay._place(parts)[:3]
    assert relay._place(urllib.parse.urlsplit("http://localhost:9/a/c")) != relay._place(parts)


def test_saml_response_forms():
    assert relay.saml_response(SAML) == (SAML, "")
    assert relay.saml_response(SAML[:40] + "\n" + SAML[40:] + "\n") == (SAML, "")
    assert relay.saml_response(SAML_BODY) == (SAML, "RELAYMARK a+b")
    assert "+" in SAML and relay.saml_response("SAMLResponse=" + SAML) == (SAML, "")
    other = base64.b64encode(b"<Assertion/>").decode()
    for bad in ("", "nonsense!", "SAMLResponse=", other, base64.b64encode(b"no xml").decode(), IDP):
        with pytest.raises(ValueError) as e:
            relay.saml_response(bad)
        assert str(e.value) == "This is not a SAML response."


def test_saml_response_refuses_dtd_and_entities():
    payloads = (
        b'<!DOCTYPE r [<!ENTITY a "AAAA">]><Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol">&a;&a;&a;&a;</Response>',
        b'<!DOCTYPE Response><Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol"></Response>',
    )
    for xml in payloads:
        with pytest.raises(ValueError) as e:
            relay.saml_response(base64.b64encode(xml).decode())
        assert str(e.value) == "This is not a SAML response."


def test_provider_error_text():
    answer = "http://localhost:1455/auth/callback?error=access_denied&error_description=<b>No</b>+entry&state=S1"
    assert relay.provider_error(answer) == "access_denied - <b>No</b> entry"
    assert relay.provider_error("http://localhost:1455/auth/callback?code=c&state=S1") == ""
    assert relay.provider_error("http://localhost:1455/auth/callback?error=denied&state=S1") == "denied"


def test_status_texts_match_the_old_relay_page():
    waiting = {"kind": "oauth", "mode": "run-any", "status": "waiting", "address": "", "result": ""}
    assert relay.status_text(waiting) == "Waiting for a sign-in address."
    ready = {"kind": "oauth", "mode": "run-any", "status": "ready",
             "address": "https://idp.test/authorize?x=1", "result": ""}
    assert relay.status_text(ready) == (
        "Ready. Sign in at idp.test, then send the answer as described below. Keep this page open.")
    terminal = {"kind": "oauth", "mode": "run-any", "status": "terminal",
                "address": sign_in("https://app.test/cb"), "result": ""}
    assert relay.status_text(terminal) == (
        "This sign-in does not return to the lab. Sign in at idp.test, copy the code it shows "
        "and paste it in the terminal.")
    delivered = {"kind": "saml", "mode": "saml", "status": "delivered", "address": IDP, "result": ""}
    assert relay.status_text(delivered) == "Answer delivered. Continue in the terminal."
    assert relay.status_text(delivered, ended=True) == (
        "Answer delivered. Continue in the terminal. The command has ended.")
    run_delivered = {"kind": "oauth", "mode": "run-tool", "status": "delivered",
                     "address": IDP, "result": ""}
    assert relay.status_text(run_delivered) == (
        "Answer delivered, and the program took it. Continue in the terminal.")
    provider = {"kind": "oauth", "mode": "run-any", "status": "delivered", "address": IDP,
                "result": "The sign-in provider refused: access_denied - No entry"}
    assert relay.status_text(provider) == "The sign-in provider refused: access_denied - No entry"
    assert relay.status_text(provider, ended=True) == (
        "The sign-in provider refused: access_denied - No entry The command has ended. "
        "The terminal shows the result. If the sign-in failed, start the command again.")
    assert relay.status_text(waiting, refusal=relay.OTHER) == relay.OTHER
    assert relay.status_text({**ready, "address": "nonsense"}) == relay.UNREADABLE
    assert relay.OTHER == "This answer belongs to another sign-in. Sign in again from this page."
    assert relay.UNREADABLE == "This address is not complete, or its server name is wrong."


# ---- engine state machine ----

def test_both_views_run_on_one_engine():
    saml = relay.start("saml", "saml", "s", "https://idp.test/saml")
    oauth = relay.start("oauth", "oauth", "o", sign_in("https://app.test/cb"))
    assert isinstance(relay.engine, relay.RelayEngine)
    assert isinstance(saml, relay.RelaySession) and type(saml) is type(oauth)
    assert saml.token != oauth.token
    assert relay.state("saml")["returns"] == ""
    assert relay.state("oauth")["returns"] == "https://app.test/cb"
    relay.answer("saml", SAML_BODY)
    relay.answer("oauth", "https://app.test/cb?code=c&state=S1")
    assert relay.wait_for_answer(saml, 1)[0] == (SAML, "RELAYMARK a+b")
    assert relay.wait_for_answer(oauth, 1)[0] == "https://app.test/cb?code=c&state=S1"
    assert relay.active("saml") is None and relay.active("oauth") is None


def test_start_validates_view_mode_and_address():
    with pytest.raises(ValueError):
        relay.start("other", "saml", "x", IDP)
    with pytest.raises(ValueError):
        relay.start("saml", "run-any", "x", IDP)
    with pytest.raises(ValueError):
        relay.start("saml", "saml", "x", "")
    with pytest.raises(ValueError):
        relay.start("saml", "saml", "x", "http://example.com/a")
    with pytest.raises(ValueError):
        relay.start("oauth", "", "x", IDP)
    with pytest.raises(ValueError):
        relay.start("oauth", "oauth", "x", IDP)  # no redirect_uri
    with pytest.raises(ValueError):
        relay.start("oauth", "run-any", "x", "javascript:alert(1)")
    with pytest.raises(ValueError):
        relay.start("oauth", "oauth", "x", "http://example.com/a")
    assert relay.active("saml") is None and relay.active("oauth") is None
    session = relay.start("oauth", "run-any", "name")
    assert session.status() == "waiting" and relay.state("oauth")["name"] == "name"
    with pytest.raises(ValueError) as e:
        relay.start("oauth", "run-any", "", "")
    assert "already running" in str(e.value)


def test_one_active_session_per_view_and_views_are_independent():
    saml = relay.start("saml", "saml", "s", "https://idp.test/saml")
    oauth = relay.start("oauth", "oauth", "o", sign_in("https://app.test/cb"))
    assert relay.active("saml") is saml and relay.active("oauth") is oauth
    for kind, mode, address in (("saml", "saml", "https://idp.test/saml"),
                                ("oauth", "oauth", sign_in("https://app.test/cb")),
                                ("oauth", "run-any", "")):
        with pytest.raises(ValueError) as e:
            relay.start(kind, mode, "second", address)
        assert "already running" in str(e.value)
    assert relay.state("saml")["kind"] == "saml" and relay.state("oauth")["kind"] == "oauth"
    relay.stop(oauth)
    assert relay.state("oauth")["active"] is False and relay.active("saml") is saml
    assert relay.start("oauth", "run-any", "new").status() == "waiting"


def test_saml_address_is_fixed_while_running():
    relay.start("saml", "", "auth-relay saml", "https://idp.test/saml")
    before = relay.state("saml")
    assert before["address"] == "https://idp.test/saml" and before["kind"] == "saml"
    assert before["mode"] == "saml" and before["returns"] == ""
    with pytest.raises(ValueError) as e:
        relay.start("saml", "saml", "second", "https://idp.test/other")
    assert "already running" in str(e.value)
    for call in (lambda: relay.sign_in("saml", "https://idp.test/other"),
                 lambda: relay.take_address("saml", "https://idp.test/other"),
                 lambda: relay.reset("saml")):
        with pytest.raises(ValueError) as e:
            call()
        assert str(e.value) == "This command has its sign-in address."
    assert relay.state("saml") == before
    signed = relay.sign_in("saml", "https://idp.test/saml", token=before["token"])
    assert signed["opened"] is True and signed["status"] == "ready"
    assert relay.state("saml")["opened"] is True


def test_saml_answer_collects_base64_and_relay_state_once():
    session = relay.start("saml", "saml", "auth-relay saml", "https://idp.test/saml")
    assert relay.state("saml")["status"] == "ready"
    with pytest.raises(ValueError) as e:
        relay.answer("saml", "not base64")
    assert str(e.value) == "This is not a SAML response."
    assert relay.state("saml")["status"] == "ready"
    assert relay.wait_for_answer(session, 0)[0] is None
    state = relay.answer("saml", SAML_BODY)
    assert state["status"] == "delivered"
    assert SAML[:40] not in json.dumps(state) and "RELAYMARK" not in json.dumps(state)
    assert session.answer == (SAML, "RELAYMARK a+b")
    answer, delivered = relay.wait_for_answer(session, 1)
    assert answer == (SAML, "RELAYMARK a+b")
    assert delivered["status"] == "delivered" and delivered["active"] is False
    assert relay.active("saml") is None and relay.state("saml")["active"] is False
    assert session.answer is None
    relay.start("saml", "saml", "next", "https://idp.test/saml2")


def test_saml_refusal_leaves_the_cli_waiting():
    session = relay.start("saml", "saml", "auth-relay saml", "https://idp.test/saml")
    for bad in ("", "nonsense!", "SAMLResponse=", base64.b64encode(b"no xml").decode(),
                base64.b64encode(b"<Assertion/>").decode(), IDP):
        with pytest.raises(ValueError) as e:
            relay.answer("saml", bad)
        assert str(e.value) == "This is not a SAML response."
    state = relay.state("saml")
    assert state["status"] == "ready" and state["result"] == ""
    assert relay.wait_for_answer(session, 0.02)[0] is None


def test_oauth_single_shot_clears_after_collect():
    address = sign_in("https://app.test/cb", "S1")
    session = relay.start("oauth", "oauth", "auth-relay oauth", address)
    state = relay.state("oauth")
    assert state["kind"] == "oauth" and state["mode"] == "oauth"
    assert state["returns"] == "https://app.test/cb" and state["status"] == "ready"
    with pytest.raises(ValueError) as e:
        relay.answer("oauth", "https://app.test/cb?code=c&state=S2")
    assert str(e.value) == "This answer belongs to another sign-in. Sign in again from this page."
    assert relay.state("oauth")["status"] == "ready"
    answer_text = "https://app.test/cb?code=c&state=S1"
    delivered = relay.answer("oauth", answer_text)
    assert delivered["status"] == "delivered" and answer_text not in json.dumps(delivered)
    assert delivered["result"] == ""
    answer, collected = relay.wait_for_answer(session, 1)
    assert answer == answer_text
    assert collected["status"] == "delivered" and collected["active"] is False
    assert relay.active("oauth") is None and session.answer is None
    assert relay.state("oauth")["active"] is False
    assert relay.start("oauth", "oauth", "next", sign_in("https://app.test/cb", "S2")).kind == "oauth"


def test_oauth_run_any_delivers_once_and_accepts_next_address():
    with Callback() as cb:
        session = relay.start("oauth", "run-any", "")
        assert relay.state("oauth")["status"] == "waiting"
        address = sign_in(cb.url, "S1")
        state = relay.take_address("oauth", address)
        assert state["status"] == "ready" and state["returns"] == cb.url
        assert state["opened"] is False
        answer = cb.url + "?code=a%2Fb+c&state=S1"
        delivered = relay.answer("oauth", answer)
        assert delivered["status"] == "delivered" and delivered["result"] == ""
        assert cb.requests == ["/auth/callback?code=a%2Fb+c&state=S1", "/success?t=TOKENMARK"]
        assert answer not in json.dumps(delivered)
        opened = relay.sign_in("oauth", sign_in(cb.url, "S2"))
        assert opened["status"] == "ready" and opened["opened"] is True
        delivered2 = relay.answer("oauth", cb.url + "?code=c&state=S2")
        assert delivered2["status"] == "delivered"
        assert cb.requests == ["/auth/callback?code=a%2Fb+c&state=S1", "/success?t=TOKENMARK",
                               "/auth/callback?code=c&state=S2", "/success?t=TOKENMARK"]
        relay.stop(session)
        assert relay.active("oauth") is None


def test_oauth_run_tool_delivers_and_stops_after_one():
    with Callback() as cb:
        session = relay.start("oauth", "run-tool", "tool --flag")
        assert relay.state("oauth")["mode"] == "run-tool"
        relay.take_address("oauth", sign_in(cb.url, "S1"))
        answer = cb.url + "?code=c&state=S1"
        delivered = relay.answer("oauth", answer)
        assert delivered["status"] == "delivered" and delivered["name"] == "tool --flag"
        assert cb.requests == ["/auth/callback?code=c&state=S1", "/success?t=TOKENMARK"]
        collected, state = relay.wait_for_answer(session, 0.05)
        assert collected == answer and state["status"] == "delivered" and state["active"] is True
        assert relay.wait_for_answer(session, 0.02)[0] is None  # each wait collects one delivery
        with pytest.raises(ValueError) as e:
            relay.answer("oauth", answer)
        assert str(e.value) == "The answer was already delivered."
        relay.stop(session)
        assert relay.active("oauth") is None


def test_localhost_delivery_follows_redirects_only_on_the_same_port():
    with Callback(lambda path: (200, None)) as other:
        def reply(path):
            if path.startswith("/success"):
                return 302, f"http://127.0.0.1:{other.port}/evil"
            return 302, "/success?t=TOKENMARK"

        with Callback(reply) as cb:
            relay.start("oauth", "run-any", "")
            relay.take_address("oauth", sign_in(cb.url, "S1"))
            answer = cb.url + "?code=a%2Fb+c&state=S1"
            state = relay.answer("oauth", answer)
            assert state["status"] == "delivered" and state["result"] == ""
            assert cb.requests == ["/auth/callback?code=a%2Fb+c&state=S1", "/success?t=TOKENMARK"]
            assert other.requests == []


def test_delivery_notes_and_refused_connection(monkeypatch):
    with Callback(lambda path: (500, None)) as cb:
        session = relay.start("oauth", "run-any", "")
        relay.take_address("oauth", sign_in(cb.url, "S1"))
        state = relay.answer("oauth", cb.url + "?code=c&state=S1")
        assert state["status"] == "delivered"
        assert state["result"] == "The command answered with HTTP 500. Read the terminal."
        assert cb.requests == ["/auth/callback?code=c&state=S1"]
        relay.stop(session)

    with Callback(lambda path: (200, None)) as gone:
        free_address = sign_in(gone.url, "S1")
        gone_url = gone.url
    session = relay.start("oauth", "run-any", "")
    relay.take_address("oauth", free_address)
    with pytest.raises(ValueError) as e:
        relay.answer("oauth", gone_url + "?code=c&state=S1")
    assert str(e.value) == "The command no longer waits for this sign-in. Start it again."
    assert relay.state("oauth")["status"] == "ready" and relay.state("oauth")["result"] == ""
    relay.stop(session)

    session = relay.start("oauth", "run-any", "")
    relay.take_address("oauth", sign_in("http://localhost:1455/auth/callback", "S1"))
    monkeypatch.setattr(relay, "deliver", lambda address, answer: None)
    state = relay.answer("oauth", "http://localhost:1455/auth/callback?code=c&state=S1")
    assert state["result"] == "The command closed the connection without a reply. Read the terminal."
    relay.stop(session)


def test_provider_error_is_delivered_and_shown():
    with Callback() as cb:
        session = relay.start("oauth", "run-any", "")
        relay.take_address("oauth", sign_in(cb.url, "S1"))
        answer = cb.url + "?error=access_denied&error_description=<b>No</b>+entry&state=S1"
        state = relay.answer("oauth", answer)
        assert state["status"] == "delivered"
        assert state["result"] == "The sign-in provider refused: access_denied - <b>No</b> entry"
        assert relay.status_text(state) == state["result"]
        assert len(cb.requests) == 1 and cb.requests[0].startswith("/auth/callback?error=access_denied")
        relay.stop(session)


def test_address_without_localhost_answer_takes_code_in_terminal():
    session = relay.start("oauth", "run-any", "")
    state = relay.take_address("oauth", sign_in("https://app.test/cb", "S1"))
    assert state["status"] == "terminal" and state["returns"] == "https://app.test/cb"
    assert relay.status_text(state) == (
        "This sign-in does not return to the lab. Sign in at idp.test, copy the code it shows "
        "and paste it in the terminal.")
    with pytest.raises(ValueError) as e:
        relay.answer("oauth", "https://app.test/cb?code=c&state=S1")
    assert str(e.value) == "This sign-in takes its code in the terminal."
    assert relay.state("oauth")["status"] == "terminal"
    relay.stop(session)


def test_same_answer_posted_twice_is_delivered_once(monkeypatch):
    calls = []

    def slow(address, answer):
        calls.append(answer)
        time.sleep(0.2)
        return 200

    monkeypatch.setattr(relay, "deliver", slow)
    relay.start("oauth", "run-any", "")
    relay.take_address("oauth", sign_in("http://localhost:1455/auth/callback", "S1"))
    answer = "http://localhost:1455/auth/callback?code=c&state=S1"
    results = []

    def post():
        try:
            results.append(("ok", relay.answer("oauth", answer)["status"]))
        except ValueError as e:
            results.append(("error", str(e)))

    threads = [threading.Thread(target=post) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(calls) == 1
    assert sorted(results) == [("error", "The answer was already delivered."), ("ok", "delivered")]


def test_wrong_answers_send_nothing():
    with Callback() as cb:
        relay.start("oauth", "run-any", "")
        relay.take_address("oauth", sign_in(cb.url, "S1"))
        port = str(cb.port)
        for wrong in (cb.url + "?code=c&state=S2", cb.url.replace(port, "1") + "?code=c&state=S1",
                      cb.url + "/x?code=c&state=S1",
                      f"http://example.com:{port}/auth/callback?code=c&state=S1"):
            with pytest.raises(ValueError) as e:
                relay.answer("oauth", wrong)
            assert "state=" not in str(e.value) and "code=" not in str(e.value)
        assert cb.requests == [] and relay.state("oauth")["status"] == "ready"


def test_second_address_replaces_the_first_and_reset_starts_over():
    with Callback() as cb:
        session = relay.start("oauth", "run-any", "")
        relay.take_address("oauth", sign_in(cb.url, "S0"))
        relay.take_address("oauth", sign_in(cb.url, "S1"))
        with pytest.raises(ValueError):
            relay.answer("oauth", cb.url + "?code=c&state=S0")
        assert cb.requests == [] and relay.state("oauth")["status"] == "ready"
        delivered = relay.answer("oauth", cb.url + "?code=c&state=S1")
        assert delivered["status"] == "delivered"
        assert cb.requests[0] == "/auth/callback?code=c&state=S1"
        reset = relay.reset("oauth")
        assert reset["status"] == "waiting" and reset["address"] == "" and reset["result"] == ""
        assert reset["opened"] is False and reset["resets"] == 1
        assert relay.state("oauth")["resets"] == 1
        with pytest.raises(ValueError) as e:
            relay.answer("oauth", cb.url + "?code=c&state=S1")
        assert str(e.value) == "There is no sign-in address yet."
        relay.stop(session)


def test_answer_stays_in_memory_only():
    saml_session = relay.start("saml", "saml", "auth-relay saml", "https://idp.test/saml")
    saml_state = relay.answer("saml", SAML_BODY)
    assert SAML[:40] not in json.dumps(saml_state) and "SAMLMARK" not in json.dumps(saml_state)
    assert saml_session.answer == (SAML, "RELAYMARK a+b")
    relay.wait_for_answer(saml_session, 1)
    assert saml_session.answer is None

    with Callback() as cb:
        session = relay.start("oauth", "run-any", "")
        relay.take_address("oauth", sign_in(cb.url, "S1"))
        answer_text = cb.url + "?code=CODEMARK&state=S1"
        state = relay.answer("oauth", answer_text)
        assert "CODEMARK" not in json.dumps(state)
        assert session.answer == answer_text
        refused = []
        relay.take_address("oauth", sign_in(cb.url, "S2"))
        assert session.answer is None
        with pytest.raises(ValueError) as e:
            relay.answer("oauth", cb.url + "?code=SECRETCODE&state=S9")
        refused.append(str(e.value))
        assert all("SECRETCODE" not in text and "S9" not in text for text in refused)
        relay.stop(session)
    kept = [p.read_text(errors="replace") for p in Path(os.environ["HOME"]).rglob("*") if p.is_file()]
    assert not [text for text in kept if "CODEMARK" in text or SAML[:40] in text]


def test_wait_for_answer_timeout_and_stop():
    session = relay.start("oauth", "oauth", "auth-relay oauth", sign_in("https://app.test/cb"))
    answer, state = relay.wait_for_answer(session, 0.05)
    assert answer is None and state["status"] == "ready" and state["active"] is True
    assert relay.active("oauth") is session
    collected = []
    thread = threading.Thread(target=lambda: collected.append(relay.wait_for_answer(session, 5)))
    thread.start()
    time.sleep(0.05)
    relay.stop(session)
    thread.join(2)
    assert not thread.is_alive()
    assert collected[0][0] is None and collected[0][1]["active"] is False
    assert relay.active("oauth") is None and relay.state("oauth")["active"] is False


def test_find_session_by_token_among_both_views():
    saml = relay.start("saml", "saml", "s", "https://idp.test/saml")
    oauth = relay.start("oauth", "run-any", "o")
    assert relay.find_session(saml.token) is saml
    assert relay.find_session(oauth.token) is oauth
    for bad in ("", "wrong", None):
        with pytest.raises(relay.RelayRefused):
            relay.find_session(bad)
    relay.stop(saml)
    relay.stop(oauth)
    with pytest.raises(ValueError) as e:
        relay.find_session(oauth.token)
    assert "no active sign-in" in str(e.value)


def test_session_token_is_per_session_and_checked():
    session = relay.start("oauth", "run-any", "")
    token = session.token
    assert token and relay.state("oauth")["token"] == token
    for bad in ("", "wrong", None):
        with pytest.raises(relay.RelayRefused):
            relay.check_token(session, bad)
    for call in (lambda: relay.take_address("oauth", sign_in(), token="wrong"),
                 lambda: relay.sign_in("oauth", sign_in(), token="wrong"),
                 lambda: relay.answer("oauth", "http://localhost:1455/auth/callback?code=c&state=S1",
                                      token="wrong"),
                 lambda: relay.reset("oauth", token="wrong")):
        with pytest.raises(relay.RelayRefused):
            call()
    assert relay.state("oauth")["address"] == "" and relay.state("oauth")["status"] == "waiting"
    assert relay.take_address("oauth", sign_in(), token=token)["status"] == "ready"
    with pytest.raises(relay.RelayRefused):
        relay.stop(session, token="wrong")
    assert relay.active("oauth") is session
    relay.stop(session, token=token)
    assert relay.active("oauth") is None
    other = relay.start("oauth", "run-any", "")
    assert other.token != token


# ---- client-chosen tokens and cancelled starts ----

def test_chosen_token_is_the_session_token():
    token = "E1" * 16
    session = relay.start("oauth", "run-any", "", token=token)
    assert session.token == token and relay.state("oauth")["token"] == token
    relay.stop(session)


def test_chosen_token_is_validated():
    for token in ("a" * 32, "A" * 128, "aZ09_-" * 8):
        session = relay.start("oauth", "run-any", "", token=token)
        assert session.token == token and relay.state("oauth")["token"] == token
        relay.stop(session)
    for token in ("a" * 31, "a" * 129, "a" * 31 + "!", "a" * 31 + ".", "a" * 31 + " ", "", 5):
        with pytest.raises(ValueError):
            relay.start("oauth", "run-any", "", token=token)
        assert relay.state("oauth")["active"] is False


def test_cancelled_token_is_refused_and_pruned():
    token = "c" * 32
    with pytest.raises(ValueError):
        relay.cancel("short")
    relay.cancel(token)
    with pytest.raises(ValueError) as e:
        relay.start("saml", "saml", "late", "https://idp.test/saml", token=token)
    assert "already running" not in str(e.value)
    assert relay.state("saml")["active"] is False
    relay.engine._cancelled[token] = time.monotonic() - 1
    session = relay.start("saml", "saml", "late", "https://idp.test/saml", token=token)
    assert session.token == token
    relay.stop(session)


def test_cancelled_tokens_are_bounded(monkeypatch):
    monkeypatch.setattr(relay, "_CANCELLED_MAX", 2)
    relay.engine._cancelled.clear()
    tokens = ["b0" * 16, "b1" * 16, "b2" * 16]
    for token in tokens:
        relay.cancel(token)
    assert list(relay.engine._cancelled) == tokens[1:]
    relay.engine._cancelled.clear()


def test_stop_before_start_cancels_and_start_before_stop_stops():
    token = "F1" * 16
    relay.cancel(token)
    with pytest.raises(ValueError):
        relay.start("oauth", "run-any", "late", token=token)
    assert relay.state("oauth")["active"] is False

    token = "F2" * 16
    session = relay.start("oauth", "run-any", "early", token=token)
    assert session.token == token
    relay.stop(session, token=token)
    assert relay.state("oauth")["active"] is False

    token = "F3" * 16
    session = relay.start("oauth", "run-any", "raced", token=token)
    relay.cancel(token)  # a stop that checked the view just before the start stored the session
    assert relay.active("oauth") is None and relay.state("oauth")["active"] is False


def test_mismatched_token_on_active_session_is_still_refused():
    token, other = "G1" * 16, "G2" * 16
    session = relay.start("oauth", "run-any", "", token=token)
    with pytest.raises(relay.RelayRefused):
        relay.stop(session, token=other)
    assert relay.active("oauth") is session
    assert relay.state("oauth")["active"] is True and relay.state("oauth")["token"] == token
    relay.stop(session, token=token)
    assert relay.active("oauth") is None
