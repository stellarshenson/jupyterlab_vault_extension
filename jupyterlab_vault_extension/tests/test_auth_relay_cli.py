"""The relay CLI: saml and oauth output and timeouts, run with and without a tool, the hook."""

import asyncio
import json
import os
import signal
import sys
import time
import urllib.parse
from pathlib import Path

import pytest
import tornado.httpclient

from .auth_support import auth_env
from .test_auth_relay_engine import Callback, IDP, SAML, SAML_BODY, sign_in

ROOT = Path(__file__).resolve().parents[2]
HOOK = "auth-relay-browser"


@pytest.fixture
def jp_base_url():
    return "/"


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


async def _call(jp_fetch, action, body=None, method="GET", headers=None, params=None):
    kw = {"method": method, "headers": dict(headers or {})}
    if method != "GET":
        kw["body"] = json.dumps(body if body is not None else {})
        kw["headers"].setdefault("Content-Type", "application/json")
    if params:
        kw["params"] = params
    return await jp_fetch("jupyterlab-vault-extension", "auth", action, **kw)


async def _fail(jp_fetch, action, body=None, method="POST", headers=None):
    with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
        await _call(jp_fetch, action, body=body, method=method, headers=headers)
    raw = exc.value.response.body
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        data = {}
    return exc.value.code, data


async def _state(jp_fetch, view):
    r = await _call(jp_fetch, "relay-state", params={"view": view})
    return json.loads(r.body)


async def _wait_state(jp_fetch, view, predicate, seconds=10):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        last = await _state(jp_fetch, view)
        if predicate(last):
            return last
        await asyncio.sleep(0.05)
    raise AssertionError(f"state not reached: {last!r}")


def _env(tmp_path, port, token):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    fake = bindir / "jupyter"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    env = dict(os.environ)
    for name in ("JUPYTER_SERVER_URL", "JUPYTER_SERVER_ROOT", "JUPYTERHUB_API_TOKEN",
                 "JPY_API_TOKEN", "JUPYTERHUB_SERVICE_PREFIX", "JUPYTER_PORT"):
        env.pop(name, None)
    env.update({
        "PATH": f"{bindir}{os.pathsep}{env['PATH']}",
        "PYTHONPATH": os.pathsep.join(p for p in (str(ROOT), env.get("PYTHONPATH")) if p),
        "JUPYTER_PORT": str(port),
        "JUPYTERHUB_SERVICE_PREFIX": "/",
        "JUPYTER_TOKEN": token,
    })
    return env


def _relay_argv(*args, wait=None):
    if wait is None:
        code = ("import sys\n"
                "from jupyterlab_vault_extension.auth.cli import auth_relay_main\n"
                "raise SystemExit(auth_relay_main(sys.argv[1:]))\n")
    else:
        code = ("import sys\n"
                "from jupyterlab_vault_extension.auth import cli\n"
                f"cli.WAIT = {wait}\n"
                "raise SystemExit(cli.auth_relay_main(sys.argv[1:]))\n")
    return [sys.executable, "-c", code, *args]


def _vault_argv(*args):
    return [sys.executable, "-m", "jupyterlab_vault_extension.cli", "auth", *args]


async def _spawn(argv, env, cwd=None):
    return await asyncio.create_subprocess_exec(
        *argv, env=env, cwd=cwd, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)


async def _finish(proc, seconds=30):
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=seconds)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        raise AssertionError("process timed out")
    return proc.returncode, out.decode(), err.decode()


def _answer_for(redirect, state, code):
    parts = urllib.parse.urlsplit(redirect)
    host = "127.0.0.1" if parts.hostname in ("localhost", "127.0.0.1") else parts.hostname
    netloc = f"{host}:{parts.port}" if parts.port else host
    query = urllib.parse.urlencode({"code": code, "state": state})
    return parts._replace(netloc=netloc, query=query).geturl()


def _home_texts():
    texts = []
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME"):
        root = Path(os.environ[name]) if os.environ.get(name) else None
        if root and root.exists():
            for path in root.rglob("*"):
                if path.is_file():
                    try:
                        texts.append((str(path), path.read_text(errors="replace")))
                    except OSError:
                        pass
    return texts


# --------------------------------------------------------------------------- #
# saml and oauth capture
# --------------------------------------------------------------------------- #


async def test_relay_wait_is_ten_minutes():
    from jupyterlab_vault_extension.auth import cli

    assert cli.WAIT == 600


async def test_relay_saml_fixed_address_output_formats_and_answer_memory(
        jp_fetch, jp_serverapp, jp_http_port, tmp_path):
    from jupyterlab_vault_extension.auth import bridge

    env = _env(tmp_path, jp_http_port, jp_serverapp.identity_provider.token)
    address = "https://idp.test/saml"
    proc = await _spawn(_relay_argv("saml", address), env)
    state = await _wait_state(jp_fetch, "saml", lambda s: s["active"] and s["address"])
    assert state["address"] == address and state["mode"] == "saml" and state["returns"] == ""
    token = state["token"]
    code, data = await _fail(jp_fetch, "relay-address", {"view": "saml", "text": "https://idp.test/other"},
                             headers={"X-Auth-Relay-Token": token})
    assert code == 400 and data["error"] == "This command has its sign-in address."
    assert (await _state(jp_fetch, "saml"))["address"] == address

    r = await _call(jp_fetch, "relay-answer", {"view": "saml", "text": SAML}, method="POST",
                    headers={"X-Auth-Relay-Token": token})
    body = r.body.decode()
    assert SAML not in body and "SAMLResponse" not in body
    rc, out, err = await _finish(proc)
    assert rc == 0 and out == SAML + "\n"
    assert "sign-in page " in err and "auth/page?view=saml" in err
    assert SAML not in err and "SAMLResponse" not in err
    assert (await _state(jp_fetch, "saml"))["active"] is False

    proc = await _spawn(_relay_argv("saml", address, "--json"), env)
    state = await _wait_state(jp_fetch, "saml", lambda s: s["active"] and s["address"] == address)
    await _call(jp_fetch, "relay-answer", {"view": "saml", "text": SAML_BODY}, method="POST",
                headers={"X-Auth-Relay-Token": state["token"]})
    rc, out, err = await _finish(proc)
    assert rc == 0 and json.loads(out) == {"SAMLResponse": SAML, "RelayState": "RELAYMARK a+b"}

    answer_markers = ("SAMLMARK", "RELAYMARK", SAML[:40])
    log_path = Path(bridge._log_path())
    log_text = log_path.read_text() if log_path.exists() else ""
    for marker in answer_markers:
        assert marker not in log_text
        for path, text in _home_texts():
            assert marker not in text, (path, marker)


async def test_relay_capture_timeouts_and_ctrl_c(jp_fetch, jp_serverapp, jp_http_port, tmp_path):
    env = _env(tmp_path, jp_http_port, jp_serverapp.identity_provider.token)
    for args in (("saml", "https://idp.test/saml"),
                 ("oauth", sign_in("https://app.test/cb", "S1"))):
        proc = await _spawn(_relay_argv(*args, wait=0.3), env)
        rc, out, err = await _finish(proc, seconds=20)
        assert rc == 1 and out == ""
        lines = err.splitlines()
        assert len(lines) == 2, (args, lines)
        assert "sign-in page" in lines[0] and lines[1].startswith("auth-relay: no answer arrived in ")
        assert (await _state(jp_fetch, args[0]))["active"] is False

    proc = await _spawn(_relay_argv("saml", "https://idp.test/saml"), env)
    await _wait_state(jp_fetch, "saml", lambda s: s["active"] and s["address"])
    proc.send_signal(signal.SIGINT)
    rc, out, err = await _finish(proc, seconds=20)
    assert rc == 130 and out == "" and "Traceback" not in err
    assert (await _state(jp_fetch, "saml"))["active"] is False


async def test_relay_oauth_prints_only_the_returned_address(
        jp_fetch, jp_serverapp, jp_http_port, tmp_path):
    from jupyterlab_vault_extension.auth import bridge

    env = _env(tmp_path, jp_http_port, jp_serverapp.identity_provider.token)
    address = sign_in("https://app.test/cb", "S1")
    proc = await _spawn(_relay_argv("oauth", address), env)
    state = await _wait_state(jp_fetch, "oauth", lambda s: s["active"] and s["address"])
    assert state["mode"] == "oauth" and state["address"] == address
    cmdline = Path(f"/proc/{proc.pid}/cmdline").read_bytes().decode(errors="replace")
    assert "OAUTHMARK" not in cmdline
    answer = "https://app.test/cb?code=OAUTHMARK&state=S1"
    r = await _call(jp_fetch, "relay-answer", {"view": "oauth", "text": answer}, method="POST",
                    headers={"X-Auth-Relay-Token": state["token"]})
    assert "OAUTHMARK" not in r.body.decode()
    rc, out, err = await _finish(proc)
    assert rc == 0 and out == answer + "\n"
    lines = err.splitlines()
    assert len(lines) == 1 and "sign-in page /jupyterlab-vault-extension/auth/page?view=oauth" in lines[0]
    assert "jupyterlab-vault-extension/auth/page?view=oauth" in lines[0]
    assert "OAUTHMARK" not in err
    log_path = Path(bridge._log_path())
    if log_path.exists():
        assert "OAUTHMARK" not in log_path.read_text()
    for path, text in _home_texts():
        assert "OAUTHMARK" not in text, path


# --------------------------------------------------------------------------- #
# run with a tool, the hook and localhost delivery
# --------------------------------------------------------------------------- #


TOOL = '''
import http.server, json, os, subprocess, sys, urllib.parse
log = sys.argv[1]
print(json.dumps({"browser": os.environ["BROWSER"], "url": os.environ["AUTH_RELAY_URL"],
                  "token": os.environ["AUTH_RELAY_TOKEN"]}), flush=True)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(log, "a") as f:
            f.write(self.path + "\\n")
        if self.path.startswith("/success"):
            self.server.done = True
            self.send_response(200)
        else:
            self.send_response(302)
            self.send_header("Location", "/success?t=TOKENMARK")
        self.end_headers()
    def log_message(self, *a):
        pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
s.done = False
back = f"http://localhost:{s.server_address[1]}/auth/callback"
address = "https://idp.test/authorize?" + urllib.parse.urlencode({"redirect_uri": back, "state": "S1"})
print("ADDRESS " + address, flush=True)
subprocess.run([os.environ["BROWSER"], address], check=True)
while not s.done:
    s.handle_request()
print("DONE", flush=True)
sys.exit(7)
'''


async def test_relay_run_with_tool_uses_hook_and_delivers_once(
        jp_fetch, jp_serverapp, jp_http_port, tmp_path):
    env = _env(tmp_path, jp_http_port, jp_serverapp.identity_provider.token)
    tool = tmp_path / "tool.py"
    tool.write_text(TOOL)
    log = tmp_path / "callbacks.log"
    proc = await _spawn(_vault_argv("relay", "run", "--", sys.executable, str(tool), str(log)), env)
    state = await _wait_state(jp_fetch, "oauth",
                              lambda s: s["active"] and s["mode"] == "run-tool" and s["address"])
    assert state["name"].startswith("python")
    address = state["address"]
    redirect = state["returns"]
    assert urllib.parse.urlsplit(redirect).hostname == "localhost"
    answer = _answer_for(redirect, "S1", "CODEMARK")
    r = await _call(jp_fetch, "relay-answer", {"view": "oauth", "text": answer}, method="POST",
                    headers={"X-Auth-Relay-Token": state["token"]})
    assert "CODEMARK" not in r.body.decode()
    rc, out, err = await _finish(proc)
    assert rc == 7
    lines = out.splitlines()
    info = json.loads(lines[0])
    assert info["browser"].endswith(HOOK)
    assert info["url"] == f"http://127.0.0.1:{jp_http_port}/jupyterlab-vault-extension/auth/relay-address"
    assert info["token"] == state["token"]
    assert lines[1] == "ADDRESS " + address and lines[-1] == "DONE"
    assert log.read_text().splitlines() == [
        "/auth/callback?code=CODEMARK&state=S1", "/success?t=TOKENMARK"]
    assert "sign-in page " in err and "CODEMARK" not in err
    assert (await _state(jp_fetch, "oauth"))["active"] is False


async def test_relay_run_without_tool_delivers_repeatedly_and_ctrl_c(
        jp_fetch, jp_serverapp, jp_http_port, tmp_path):
    env = _env(tmp_path, jp_http_port, jp_serverapp.identity_provider.token)
    with Callback() as callback:
        proc = await _spawn(_vault_argv("relay", "run"), env)
        state = await _wait_state(jp_fetch, "oauth", lambda s: s["active"] and s["mode"] == "run-any")
        token = state["token"]
        for number in (1, 2):
            callback_state = f"S{number}"
            address = sign_in(callback.url, callback_state)
            r = await _call(jp_fetch, "relay-address", {"view": "oauth", "text": address}, method="POST",
                            headers={"X-Auth-Relay-Token": token})
            assert json.loads(r.body)["address"] == address
            answer = _answer_for(callback.url, callback_state, f"CODE{number}")
            r = await _call(jp_fetch, "relay-answer", {"view": "oauth", "text": answer}, method="POST",
                            headers={"X-Auth-Relay-Token": token})
            assert f"CODE{number}" not in r.body.decode()
            end = time.monotonic() + 10
            while time.monotonic() < end:
                state = await _state(jp_fetch, "oauth")
                if (len(callback.requests) >= 2 * number and state["resets"] == number
                        and state["status"] == "waiting"):
                    break
                await asyncio.sleep(0.05)
            else:
                raise AssertionError(f"delivery {number} not observed: {state!r} {callback.requests}")
        assert callback.requests == ["/auth/callback?code=CODE1&state=S1", "/success?t=TOKENMARK",
                                     "/auth/callback?code=CODE2&state=S2", "/success?t=TOKENMARK"]
        proc.send_signal(signal.SIGINT)
        rc, out, err = await _finish(proc, seconds=20)
        assert rc == 130 and out == "" and "Traceback" not in err
        assert len(err.splitlines()) == 1 and "sign-in page " in err
        assert "CODE1" not in err and "CODE2" not in err
        await _wait_state(jp_fetch, "oauth", lambda s: s["active"] is False)


async def test_relay_hook_reads_env_and_needs_jupyter_auth(jp_fetch, jp_serverapp, jp_http_port):
    from jupyterlab_vault_extension.auth import SCRIPTS_DIR

    hook = os.path.join(SCRIPTS_DIR, HOOK)
    r = await _call(jp_fetch, "relay-start", {"view": "oauth", "mode": "run-any", "name": "", "address": ""},
                    method="POST")
    state = json.loads(r.body)
    token = state["token"]
    url = f"http://127.0.0.1:{jp_http_port}/jupyterlab-vault-extension/auth/relay-address"
    address = sign_in("https://app.test/cb", "S1")
    env = dict(os.environ)
    env.update({"AUTH_RELAY_URL": url, "AUTH_RELAY_TOKEN": token,
                "AUTH_RELAY_AUTHORIZATION": f"token {jp_serverapp.identity_provider.token}"})
    proc = await _spawn([sys.executable, hook, address], env)
    rc, out, err = await _finish(proc)
    assert rc == 0, err
    assert (await _state(jp_fetch, "oauth"))["address"] == address

    await _call(jp_fetch, "relay-reset", {"view": "oauth"}, method="POST",
                headers={"X-Auth-Relay-Token": token})
    env.pop("AUTH_RELAY_AUTHORIZATION")
    proc = await _spawn([sys.executable, hook, address], env)
    rc, out, err = await _finish(proc)
    assert rc == 1 and err.startswith("auth-relay: ")
    assert (await _state(jp_fetch, "oauth"))["address"] == ""

    env["AUTH_RELAY_AUTHORIZATION"] = f"token {jp_serverapp.identity_provider.token}"
    env["AUTH_RELAY_TOKEN"] = "wrong-token"
    proc = await _spawn([sys.executable, hook, address], env)
    rc, out, err = await _finish(proc)
    assert rc == 1 and "earlier command" in err
    assert (await _state(jp_fetch, "oauth"))["address"] == ""
    await _call(jp_fetch, "relay-stop", {"view": "oauth"}, method="POST",
                headers={"X-Auth-Relay-Token": token})


# --------------------------------------------------------------------------- #
# usage errors and the missing tool
# --------------------------------------------------------------------------- #


async def test_relay_usage_errors_and_missing_tool(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    for argv in (
        _relay_argv("oauth", "https://idp.test/authorize?state=S1"),
        _relay_argv("saml", "javascript:alert(1)"),
        _vault_argv("relay", "oauth", IDP),
    ):
        proc = await _spawn(argv, env)
        rc, out, err = await _finish(proc)
        assert rc == 2 and out == "" and "usage" in err, (argv, rc, out, err)
        if "oauth" in argv:
            assert "redirect_uri" in err, (argv, err)

    proc = await _spawn(_vault_argv("relay", "run", "--", "no-such-tool"), env)
    rc, out, err = await _finish(proc)
    assert rc == 127 and out == ""
    assert err == "auth-relay: no-such-tool: command not found\n"
