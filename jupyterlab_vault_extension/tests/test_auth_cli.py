"""The auth CLI: route calls, exit codes, token output, locked vault wait and aliases."""

import asyncio
import contextlib
import io
import json
import os
import subprocess
import sys
import threading
import tomllib
import urllib.parse
from pathlib import Path

import http.server
import pytest

from .auth_support import (
    ACCOUNT,
    ROLE,
    START_URL,
    auth_env,
    auth_vault,
    data_dir,
    home_dir,
    iso,
    portal_section,
    profile_sections,
    saml_section,
    static_section,
    write_config,
    write_state,
)

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT


class StubBridge:
    """A local HTTP stub recording each auth and vault request and answering canned JSON."""

    def __init__(self):
        self.requests = []
        self.server = None

    @staticmethod
    def profile(name, kind, method, **fields):
        out = {
            "name": name, "kind": kind, "method": method, "group": "Ops",
            "region": "eu-north-1", "expires": "2099-01-01T00:00:00+00:00",
            "issued": "2026-01-01T00:00:00+00:00", "expires_estimated": False,
            "auto_renew": False, "cache_token": False, "token_cached": False,
            "vault_synced": False, "refresh_token": False, "setup_link": "",
            "setup_link_set": False, "start_url": "", "token": False,
            "account": "", "role": "", "renews": None, "renews_at": None, "renewal": None,
        }
        out.update(fields)
        return out

    def profiles(self):
        return [
            self.profile("portal", "portal", "portal-token", token=True, auto_renew=True,
                         refresh_token=True, setup_link=START_URL, start_url=START_URL,
                         cache_token=True, token_cached=True, vault_synced=True),
            self.profile("saml", "saml", "saml-passkey"),
            self.profile("static", "static", "static-vault"),
            self.profile("ext", "saml", "saml-azlogin"),
        ]

    def answer(self, method, parsed, body):
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path.endswith("/vault/status"):
            return 200, {"initialized": True, "unlocked": True, "slots": [], "path": "/tmp/vault"}
        if not path.startswith("/jupyterlab-vault-extension/auth/"):
            return 404, {"error": "not found"}
        action = path.rsplit("/", 1)[-1]
        if action == "profiles":
            return 200, self.profiles()
        if action == "config-candidates":
            return 200, {"profiles": [{"name": "cand", "method_hint": "static-vault",
                                       "region": "eu-north-1"}]}
        if action == "start":
            return 200, {"url": "https://login.example/saml"}
        if action == "token":
            return 200, {"profile": query.get("profile", [""])[0], "kind": "portal-token",
                         "token": "TOKENMARK", "sso_region": "eu-north-1",
                         "expires": "2099-01-01T00:00:00+00:00"}
        if action in ("configure", "config", "rename"):
            name = body.get("profile") or body.get("name")
            return 200, {"name": name, "kind": "portal",
                         "method": body.get("method", "portal-token"),
                         "auto_renew": bool(body.get("auto_renew", False)),
                         "group": body.get("group", ""),
                         "setup_link": body.get("setup_link", "")}
        if action == "remove":
            return 200, {"removed": body.get("profile")}
        if action == "settings":
            return 200, {"profile": body.get("profile"), "cache_token": bool(body.get("cache_token"))}
        if action == "saml":
            return 200, {"profile": body.get("profile"), "role": "Role", "expires": "2099-01-01T00:00:00+00:00"}
        if action == "portal":
            return 200, {"profile": body.get("profile"), "role": "Role",
                         "expires": "2099-01-01T00:00:00+00:00", "token": True}
        if action == "renew":
            return 200, {"profile": body.get("profile"), "expires": "2099-01-01T00:00:00+00:00"}
        if action == "portal-device":
            if method == "POST":
                if body.get("disable"):
                    return 200, {"profile": body.get("profile"), "refresh_token": False, "disabled": True}
                if body.get("cancel"):
                    return 200, {"profile": body.get("profile"), "pending": False}
                return 200, {"profile": body.get("profile"), "url": "https://device.example/approve",
                             "user_code": "ABCD-EFGH", "expires_in": 0}
            return 200, {"status": "done", "profile": query.get("profile", [""])[0]}
        if action == "relay-start":
            return 200, {"active": True, "kind": body.get("view"), "mode": body.get("mode"),
                         "name": body.get("name", ""), "status": "waiting",
                         "address": body.get("address", ""), "returns": "", "result": "",
                         "resets": 0, "opened": False, "token": "RELAYTOKEN"}
        if action == "relay-wait":
            view = query.get("view", [""])[0]
            answer = "U0FNTFVSRQ==" if view == "saml" else "https://app.test/cb?code=c&state=S1"
            return 200, {"active": True, "kind": view, "mode": "saml", "name": "", "status": "delivered",
                         "address": "", "returns": "", "result": "", "resets": 0, "opened": False,
                         "token": "RELAYTOKEN", "timed_out": False, "answer": answer,
                         "relay_state": "RS" if view == "saml" else ""}
        if action in ("relay-stop", "relay-reset", "relay-address"):
            return 200, {"active": False, "kind": body.get("view", "oauth"), "mode": "", "name": "",
                         "status": "waiting", "address": "", "returns": "", "result": "",
                         "resets": 0, "opened": False, "token": ""}
        return 404, {"error": "not found"}

    def __enter__(self):
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                parsed = urllib.parse.urlsplit(self.path)
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = raw.decode("utf-8", "replace")
                stub.requests.append({
                    "method": self.command, "path": parsed.path, "query": parsed.query,
                    "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                status, payload = stub.answer(self.command, parsed, body)
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _handle

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def auth_calls(self):
        return [r for r in self.requests if "/jupyterlab-vault-extension/auth/" in r["path"]]

    def actions(self):
        return [r["path"].rsplit("/", 1)[-1] for r in self.auth_calls()]


def _run_main(monkeypatch, argv):
    """Run jupyterlab-vault in-process with captured streams as a console run would."""
    import jupyterlab_vault_extension.cli as jv_cli

    monkeypatch.setattr(sys, "argv", ["jupyterlab-vault", *argv])
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = jv_cli.main()
        except SystemExit as e:
            if isinstance(e.code, str):
                err.write(e.code + "\n")
                code = 1
            else:
                code = 0 if e.code is None else e.code
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def stub(monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli
    from jupyterlab_vault_extension.auth import cli as auth_cli

    with StubBridge() as s:
        monkeypatch.setattr(jv_cli, "_found", (s.base, "TOK123"))
        monkeypatch.setattr(auth_cli, "open_in_browser", lambda url: True)
        yield s


def _assert_auth_requests(stub, expected):
    """Every auth request carries the CLI header, the token and the expected action."""
    kinds = [r["path"].rsplit("/", 1)[-1] for r in stub.auth_calls()]
    for action in expected:
        assert action in kinds, (action, kinds)
    for r in stub.auth_calls():
        assert r["headers"].get("x-aws-bridge-cli") == "1", r
        assert r["headers"].get("authorization") == "token TOK123", r
        if r["path"].endswith("/token"):
            assert r["headers"].get("x-aws-bridge-token") == "1", r
        else:
            assert "x-aws-bridge-token" not in r["headers"], r


# --------------------------------------------------------------------------- #
# ACC-CLI-530: every command calls its matching auth route
# --------------------------------------------------------------------------- #


def test_required_auth_commands_call_their_matching_routes(monkeypatch, stub):
    redirect = urllib.parse.urlencode({"redirect_uri": "https://app.test/cb", "state": "S1"})
    cases = [
        (["auth", "profiles", "--json"], "profiles"),
        (["auth", "configure", "--profile", "new", "--method", "portal-token",
          "--group", "Ops", "--region", "eu-north-1", "--portal-account-id", ACCOUNT,
          "--portal-role-name", ROLE, "--portal-start-url", START_URL, "--json"], "configure"),
        (["auth", "sign-in", "saml"], "start"),
        (["auth", "renew", "portal"], "renew"),
        (["auth", "token", "portal"], "token"),
        (["auth", "relay", "saml", "https://idp.test/saml"], "relay-wait"),
        (["auth", "relay", "oauth", f"https://idp.test/authorize?{redirect}"], "relay-wait"),
        (["auth", "relay", "run", "--", sys.executable, "-c", "pass"], "relay-stop"),
    ]
    for argv, route in cases:
        before = len(stub.auth_calls())
        code, out, err = _run_main(monkeypatch, argv)
        assert code == 0, (argv, out, err)
        if "relay" in argv:
            assert "sign-in page" in err and len(err.strip().splitlines()) == 1, (argv, err)
        else:
            assert err == "", (argv, err)
        new = stub.auth_calls()[before:]
        assert any(r["path"].endswith("/" + route) for r in new), (argv, [r["path"] for r in new])
        assert all(r["path"].startswith("/jupyterlab-vault-extension/auth/") for r in new), argv
    _assert_auth_requests(stub, ["profiles", "configure", "start", "renew", "token",
                                 "relay-wait", "relay-stop"])
    starts = [r["body"] for r in stub.auth_calls() if r["path"].endswith("/relay-start")]
    assert any(b["view"] == "saml" and b["mode"] == "saml" and b["address"] == "https://idp.test/saml"
               for b in starts)
    assert any(b["view"] == "oauth" and b["mode"] == "oauth"
               and "redirect_uri" in b["address"] for b in starts)
    assert any(b["view"] == "oauth" and b["mode"] == "run-tool" for b in starts)


def test_supporting_bridge_commands_call_their_matching_routes(monkeypatch, stub):
    stdin_cases = [
        (["auth", "saml", "saml"], "saml", "SAMLREGION"),
        (["auth", "portal", "portal"], "portal", '{"token":"T","sso_region":"eu-north-1"}'),
    ]
    cases = [
        (["auth", "candidates", "--json"], "config-candidates"),
        (["auth", "set", "portal", "--group", "New"], "config"),
        (["auth", "cache", "portal", "on", "--json"], "settings"),
        (["auth", "remove", "portal"], "remove"),
        (["auth", "rename", "portal", "renamed", "--json"], "rename"),
        (["auth", "auto-renew", "status", "--json"], "profiles"),
        (["auth", "auto-renew", "on", "portal"], "config"),
        (["auth", "auto-renew", "disable", "portal"], "portal-device"),
        (["auth", "auto-renew", "enable", "portal"], "portal-device"),
        (["auth", "auto-renew", "now", "portal"], "renew"),
    ]
    stdin_map = {tuple(argv): text for argv, route, text in stdin_cases}
    original_stdin = sys.stdin
    for argv, route in cases + [(argv, route) for argv, route, _ in stdin_cases]:
        stdin_text = stdin_map.get(tuple(argv))
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin_text) if stdin_text is not None else original_stdin)
        before = len(stub.auth_calls())
        code, out, err = _run_main(monkeypatch, argv)
        assert code == 0, (argv, out, err)
        if "relay" in argv:
            assert "sign-in page" in err and len(err.strip().splitlines()) == 1, (argv, err)
        else:
            assert err == "", (argv, err)
        new = stub.auth_calls()[before:]
        assert any(r["path"].endswith("/" + route) for r in new), (argv, [r["path"] for r in new])
    _assert_auth_requests(stub, ["config-candidates", "config", "settings", "remove", "rename",
                                 "profiles", "portal-device", "renew", "saml", "portal"])


def test_configure_and_set_no_longer_accept_duration_or_remember(monkeypatch):
    from jupyterlab_vault_extension.auth import bridge, cli as auth_cli

    for fields in (bridge.CONFIG_FIELDS, auth_cli.CONFIG_FIELDS):
        assert "azure_default_duration_hours" not in fields
        assert "azure_default_remember_me" not in fields
    for command in ("configure", "set"):
        code, out, err = _run_main(monkeypatch, ["auth", command, "--help"])
        assert code == 0 and err == ""
        assert "--azure-default-duration-hours" not in out
        assert "--azure-default-remember-me" not in out
        assert "--azure-default-role-arn" in out


# --------------------------------------------------------------------------- #
# real test server: exit codes, profile model, token output, validation
# --------------------------------------------------------------------------- #


@pytest.fixture
def jp_base_url():
    return "/"


async def _run_cli(argv, stdin_text=None):
    import jupyterlab_vault_extension.cli as jv_cli

    def call():
        old_argv, old_stdin = sys.argv, sys.stdin
        sys.argv = ["jupyterlab-vault", *argv]
        if stdin_text is not None:
            sys.stdin = io.StringIO(stdin_text)
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = jv_cli.main()
                except SystemExit as e:
                    if isinstance(e.code, str):
                        err.write(e.code + "\n")
                        code = 1
                    else:
                        code = 0 if e.code is None else e.code
        finally:
            sys.argv, sys.stdin = old_argv, old_stdin
        return code, out.getvalue(), err.getvalue()

    return await asyncio.to_thread(call)


def _portal_state(**fields):
    entry = {"token": True, "auto_renew": True, "refresh_token": False, "cache_token": True,
             "sso_region": "eu-north-1", "expires": iso(3600), "issued": iso(-60),
             "start_url": START_URL, "group": "Ops"}
    entry.update(fields)
    write_state({
        "portal": entry,
        "saml": {"method": "saml-passkey", "expires": iso(3600), "issued": iso(-60), "group": "Ops"},
        "static": {"added": True, "method": "static-vault", "group": "Ops"},
        "ext": {"method": "saml-azlogin", "expires": iso(3600), "issued": iso(-60), "group": "Ops"},
    })


def _write_three_profiles():
    write_config(profile_sections(portal_section("portal"), saml_section("saml"),
                                  static_section("static"), saml_section("ext")))
    _portal_state()


async def test_token_reads_cached_secret_and_fails_without_one(jp_fetch, jp_serverapp, jp_http_port, monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli
    from jupyterlab_vault_extension.auth import bridge

    _write_three_profiles()
    secret = "PORTAL-SECRET-SENTINEL"
    bridge.TOKENS["portal"] = (secret, "eu-north-1")
    monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{jp_http_port}",
                                           jp_serverapp.identity_provider.token))
    code, out, err = await _run_cli(["auth", "token", "portal"])
    assert code == 0 and out == secret + "\n" and err == ""
    usage = data_dir() / "usage.json"
    if usage.exists():
        assert "web token" not in usage.read_text()

    code, out, err = await _run_cli(["auth", "token", "saml"])
    assert code == 1 and out == "" and len(err.strip().splitlines()) == 1
    assert "no cached secret" in err and secret not in err
    log_text = Path(bridge._log_path()).read_text() if Path(bridge._log_path()).exists() else ""
    assert secret not in log_text


async def test_profiles_configure_and_exit_codes(jp_fetch, jp_serverapp, jp_http_port, monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli

    _write_three_profiles()
    monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{jp_http_port}",
                                           jp_serverapp.identity_provider.token))
    code, out, err = await _run_cli(["auth", "profiles", "--json"])
    assert code == 0 and err == ""
    assert [p["name"] for p in json.loads(out)] == ["portal", "saml", "static", "ext"]

    config_before = (home_dir() / ".aws" / "config").read_bytes()
    state_before = (data_dir() / "aws-login-bridge-state.json").read_bytes()
    code, out, err = await _run_cli(["auth", "configure", "--profile", "cfg-bad", "--method", "bogus"])
    assert code == 1 and out == "" and len(err.strip().splitlines()) == 1
    assert "unknown authentication method" in err
    assert (home_dir() / ".aws" / "config").read_bytes() == config_before
    assert (data_dir() / "aws-login-bridge-state.json").read_bytes() == state_before

    code, out, err = await _run_cli(["auth", "bogus"])
    assert code == 2 and out == "" and "usage" in err

    code, out, err = await _run_cli(["auth", "configure", "--profile", "cfg-one",
                                     "--method", "static-vault", "--group", "Ops",
                                     "--region", "eu-north-1", "--vault-service", "svc/one",
                                     "--json"])
    assert code == 0 and err == ""
    added = json.loads(out)
    assert added["name"] == "cfg-one" and added["kind"] == "static"
    assert "[profile cfg-one]" in (home_dir() / ".aws" / "config").read_text()


async def test_validation_failures_exit_one_line_and_write_nothing(
        jp_fetch, jp_serverapp, jp_http_port, auth_vault, monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli

    _write_three_profiles()
    monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{jp_http_port}",
                                           jp_serverapp.identity_provider.token))
    config_before = (home_dir() / ".aws" / "config").read_bytes()
    state_path = data_dir() / "aws-login-bridge-state.json"
    state_before = state_path.read_bytes()
    cases = [
        (["auth", "configure", "--profile", "portal", "--method", "portal-token"], 1),
        (["auth", "configure", "--profile", "cli-bad", "--method", "static-vault",
          "--setup-link", "ftp://bad.example.test/"], 1),
        (["auth", "configure", "--profile", "cfg-bad", "--method", "saml-passkey",
          "--group", "Ops", "--azure-default-duration-hours", "12"], 2),
        (["auth", "set", "saml", "--azure-default-remember-me", "true"], 2),
        (["auth", "configure", "--method", "static-vault"], 2),
        (["auth", "set", "no-such-profile", "--group", "X"], 1),
        (["auth", "set", "portal", "--auto-renew", "maybe"], 1),
        (["auth", "set", "portal", "--setup-link", "javascript:alert(1)"], 1),
        (["auth", "set", "portal", "--group", "a" * 65], 1),
        (["auth", "remove", "no-such-profile"], 1),
        (["auth", "rename", "portal", "bad name"], 1),
        (["auth", "rename", "portal", "saml"], 1),
        (["auth", "cache", "portal", "maybe"], 1),
        (["auth", "auto-renew", "on", "saml"], 1),
        (["auth", "auto-renew", "off", "static"], 1),
        (["auth", "auto-renew", "status", "no-such-profile"], 1),
        (["auth", "auto-renew", "enable", "saml"], 1),
        (["auth", "auto-renew", "disable", "saml"], 1),
        (["auth", "auto-renew", "disable"], 2),
        (["auth", "renew", "saml"], 1),
        (["auth", "renew", "no-such-profile"], 1),
        (["auth", "sign-in", "ext"], 1),
        (["auth", "sign-in", "static"], 1),
        (["auth", "sign-in", "no-such-profile"], 1),
        (["auth", "saml", "no-such-profile"], 1),
        (["auth", "portal", "no-such-profile"], 1),
        (["auth", "bogus"], 2),
        (["auth", "--bad-option"], 2),
        (["auth", "auto-renew"], 2),
    ]
    for argv, expected in cases:
        stdin_text = "X" if argv[1] in ("saml", "portal") else None
        code, out, err = await _run_cli(argv, stdin_text)
        assert code == expected, (argv, code, out, err)
        assert out == "", (argv, out)
        assert err.strip(), argv
        if expected == 1:
            assert len(err.strip().splitlines()) == 1, (argv, err)
        else:
            assert "usage" in err, (argv, err)
    assert (home_dir() / ".aws" / "config").read_bytes() == config_before
    assert state_path.read_bytes() == state_before


async def test_saml_and_portal_commands_keep_secrets_out_of_text_and_files(
        jp_fetch, jp_serverapp, jp_http_port, auth_vault, monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli
    from jupyterlab_vault_extension.auth import bridge

    _write_three_profiles()
    monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{jp_http_port}",
                                           jp_serverapp.identity_provider.token))
    creds = {"Version": 1, "AccessKeyId": "AKIA-SECRET-MARKER", "SecretAccessKey": "SK-SECRET-MARKER",
             "SessionToken": "ST-SECRET-MARKER", "Expiration": iso(3600)}
    monkeypatch.setattr(bridge.az, "parse_role", lambda saml, want: (
        f"arn:aws:iam::{ACCOUNT}:role/Role", "principal"))
    monkeypatch.setattr(bridge.az, "assume_role", lambda *args: dict(creds))
    monkeypatch.setattr(bridge.helper, "store", lambda *a, **k: None)
    monkeypatch.setattr(bridge, "aws", lambda creds, region, *args: {
        "Account": ACCOUNT, "Arn": f"arn:sts::{ACCOUNT}:assumed-role/AWSReservedSSO_{ROLE}_abc/session"})

    code, out, err = await _run_cli(["auth", "saml", "saml"], stdin_text="SAML-SECRET-MARKER")
    assert code == 0 and err == ""
    assert "signed in saml" in out and "SAML-SECRET-MARKER" not in out
    access_key = "AKIA" + "PORTALMARKER" * 2
    secret_key = ("SKPORTALMARKER" + "X" * 40)[:40]
    session_token = ("STPORTALMARKER" + "Y" * 100)[:100]
    payload = json.dumps({"aws_access_key_id": access_key,
                          "aws_secret_access_key": secret_key,
                          "aws_session_token": session_token})
    code, out, err = await _run_cli(["auth", "portal", "portal"], stdin_text=payload)
    assert code == 0 and err == ""
    assert "signed in portal" in out and "token=no" in out
    for secret in ("AKIA-SECRET-MARKER", "SK-SECRET-MARKER", "ST-SECRET-MARKER",
                   "SAML-SECRET-MARKER", "PORTALMARKER"):
        assert secret not in out and secret not in err, secret
        assert secret not in (data_dir() / "aws-login-bridge-state.json").read_text(), secret
        assert secret not in (home_dir() / ".aws" / "config").read_text(), secret
        log_path = Path(bridge._log_path())
        if log_path.exists():
            assert secret not in log_path.read_text(), secret


async def test_locked_vault_sign_in_raises_unlock_and_times_out(
        jp_fetch, jp_serverapp, jp_http_port, auth_vault, monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli
    from jupyterlab_vault_extension import cli as base_cli

    write_config(profile_sections(saml_section("saml")))
    write_state({"saml": {"method": "saml-passkey", "group": "Ops"}})
    auth_vault.lock()
    monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{jp_http_port}",
                                           jp_serverapp.identity_provider.token))
    raised = []

    def fake_trigger(command_id, args_obj, label, message, seconds=None):
        raised.append(command_id)

    monkeypatch.setattr(base_cli, "_trigger", fake_trigger)
    code, out, err = await _run_cli(["auth", "sign-in", "saml", "--timeout", "1"])
    assert code == 1 and out == ""
    lines = err.strip().splitlines()
    assert len(lines) == 1 and "locked" in lines[0].lower()
    assert raised == ["passkey:vault-unlock"]


async def test_auto_renew_enable_keeps_device_secrets_out_of_output_and_files(
        jp_fetch, jp_serverapp, jp_http_port, auth_vault, monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.auth import cli as auth_cli

    write_config(profile_sections(portal_section("portal")))
    write_state({"portal": {"token": True, "auto_renew": False, "refresh_token": False,
                            "cache_token": False, "sso_region": "eu-north-1",
                            "expires": iso(3600), "issued": iso(-60),
                            "start_url": START_URL, "group": "Ops"}})
    monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{jp_http_port}",
                                           jp_serverapp.identity_provider.token))
    monkeypatch.setattr(auth_cli, "open_in_browser", lambda url: True)
    monkeypatch.setattr(auth_cli, "ENABLE_POLL", 0.0)
    creds = {"Version": 1, "AccessKeyId": "AKIA-ENABLE-MARKER",
             "SecretAccessKey": "SK-ENABLE-MARKER", "SessionToken": "ST-ENABLE-MARKER",
             "Expiration": iso(3600)}
    bundle = {"refresh_token": "REFRESH-SENTINEL", "client_id": "client-id",
              "client_secret": "CLIENT-SECRET-SENTINEL", "sso_region": "eu-north-1",
              "start_url": START_URL}
    monkeypatch.setattr(bridge.helper, "start_device_login", lambda start, region: {
        "client_id": "client-id", "client_secret": "CLIENT-SECRET-SENTINEL",
        "device_code": "DEVICE-CODE-SENTINEL", "user_code": "ABCD-EFGH",
        "verification_uri": START_URL, "verification_uri_complete": START_URL + "?code=ABCD",
        "interval": 0, "expires_at": iso(600), "sso_region": region, "start_url": start})
    monkeypatch.setattr(bridge.helper, "poll_device_login", lambda pending: {
        "status": "ok", "access_token": "ACCESS-TOKEN-SENTINEL",
        "refresh_token": "REFRESH-SENTINEL", "bundle": json.dumps(bundle)})
    monkeypatch.setattr(bridge.helper, "role_credentials", lambda *a, **k: dict(creds))
    monkeypatch.setattr(bridge.helper, "store", lambda *a, **k: None)
    monkeypatch.setattr(bridge, "aws", lambda creds, region, *args: {
        "Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/AWSReservedSSO_{ROLE}_abc/session"})

    code, out, err = await _run_cli(["auth", "auto-renew", "enable", "portal"])
    assert code == 0 and err == ""
    assert "Approval code: ABCD-EFGH" in out and "auto-renew enabled for portal" in out
    texts = [out, err]
    log_path = Path(bridge._log_path())
    if log_path.exists():
        texts.append(log_path.read_text())
    texts.append((data_dir() / "aws-login-bridge-state.json").read_text())
    texts.append((home_dir() / ".aws" / "config").read_text())
    for sentinel in ("CLIENT-SECRET-SENTINEL", "DEVICE-CODE-SENTINEL", "REFRESH-SENTINEL",
                     "ACCESS-TOKEN-SENTINEL", "SK-ENABLE-MARKER", "ST-ENABLE-MARKER"):
        assert all(sentinel not in text for text in texts), sentinel


async def test_kept_entry_points_delegate_against_test_server(
        jp_fetch, jp_serverapp, jp_http_port, tmp_path):
    _write_three_profiles()
    env = _subprocess_env(tmp_path, jp_http_port, jp_serverapp.identity_provider.token)
    profiles = await _subprocess([
        sys.executable, "-c",
        "import sys; from jupyterlab_vault_extension.auth.cli import aws_login_bridge_main; "
        "raise SystemExit(aws_login_bridge_main())", "profiles", "--json"], env)
    assert profiles.returncode == 0, profiles.stderr
    assert [p["name"] for p in json.loads(profiles.stdout)] == ["portal", "saml", "static", "ext"]
    relay_help = await _subprocess([sys.executable, "-c",
        "from jupyterlab_vault_extension.auth.cli import auth_relay_main; "
        "raise SystemExit(auth_relay_main())", "--help"], env)
    assert relay_help.returncode == 0 and "saml" in relay_help.stdout
    bridge_help = await _subprocess([sys.executable, "-c",
        "from jupyterlab_vault_extension.auth.cli import aws_login_bridge_main; "
        "raise SystemExit(aws_login_bridge_main())", "--help"], env)
    assert bridge_help.returncode == 0
    for command in ("profiles", "configure", "token", "sign-in", "auto-renew", "migrate"):
        assert command in bridge_help.stdout, command
    az_help = await _subprocess([sys.executable, "-c",
        "from jupyterlab_vault_extension.auth.cli import azlogin_main; "
        "raise SystemExit(azlogin_main())", "--help"], env)
    assert az_help.returncode == 0 and "--method" in az_help.stdout


async def test_azlogin_names_a_missing_optional_package_in_subprocess(tmp_path):
    script = (
        "import importlib.util, sys\n"
        "real = importlib.util.find_spec\n"
        "importlib.util.find_spec = lambda n, *a: None if n == 'textual' else real(n, *a)\n"
        "sys.argv = ['azlogin', '--mode', 'tui', 'demo']\n"
        "from jupyterlab_vault_extension.auth.cli import azlogin_main\n"
        "raise SystemExit(azlogin_main())\n"
    )
    result = await _subprocess([sys.executable, "-c", script],
                               env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert result.returncode == 1
    assert "textual>=0.80" in result.stderr


async def test_importing_auth_does_not_set_colorterm():
    env = {k: v for k, v in os.environ.items() if k != "COLORTERM"}
    env["PYTHONPATH"] = str(ROOT)
    script = (
        "import os\n"
        "from jupyterlab_vault_extension.auth import handlers\n"
        "print(os.environ.get('COLORTERM', ''))\n"
    )
    result = await _subprocess([sys.executable, "-c", script], env=env)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


# --------------------------------------------------------------------------- #
# ACC-CLI-536: stopped server and a missing auth route
# --------------------------------------------------------------------------- #


def test_cli_server_stopped_and_route_404_exit_one_line_and_write_nothing(monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli
    from jupyterlab_vault_extension.vault import upgrade

    # The first-call migration marker is not the auth command's file; pre-create it.
    upgrade._write_marker()
    before = _tree_snapshot()

    class NotFound(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><body>404 Not Found</body></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), NotFound)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{server.server_address[1]}", "T"))
        code, out, err = _run_main(monkeypatch, ["auth", "profiles"])
        assert code == 1 and out == "" and len(err.strip().splitlines()) == 1
        assert "auth route profiles" in err
    finally:
        server.shutdown()
        server.server_close()

    dead_port = server.server_address[1]
    monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{dead_port}", "T"))
    # The CLI looks for a server again after each call that got no answer.
    monkeypatch.setattr(jv_cli, "_server_list", lambda: {})
    code, out, err = _run_main(monkeypatch, ["auth", "profiles"])
    assert code == 1 and out == "" and len(err.strip().splitlines()) == 1
    assert "auth route profiles" in err
    monkeypatch.setattr(sys, "stdin", io.StringIO("X"))
    for argv, route in ((["auth", "saml", "saml"], "saml"),
                        (["auth", "renew", "portal"], "renew")):
        code, out, err = _run_main(monkeypatch, argv)
        assert code == 1 and out == "" and len(err.strip().splitlines()) == 1
        assert f"auth route {route}" in err, (argv, err)

    jv_cli._forget_server()
    for name in ("JUPYTER_SERVER_URL", "JUPYTER_SERVER_ROOT", "JUPYTERHUB_SERVICE_PREFIX",
                 "JUPYTER_PORT"):
        monkeypatch.delenv(name, raising=False)
    code, out, err = _run_main(monkeypatch, ["auth", "profiles"])
    assert code == 1 and out == "" and len(err.strip().splitlines()) == 1
    assert "auth route profiles" in err
    assert _tree_snapshot() == before


def test_profiles_listed_and_unknown_route_maps_to_one_line(monkeypatch):
    from jupyterlab_vault_extension.auth import client

    with StubBridge() as stub:
        import jupyterlab_vault_extension.cli as jv_cli
        monkeypatch.setattr(jv_cli, "_found", (stub.base, "T"))
        assert client.request("GET", "profiles")[0]["name"] == "portal"
        with pytest.raises(client.AuthClientError) as exc:
            client.request("GET", "gone-route")
        assert exc.value.unreachable and "auth route gone-route" in str(exc.value)


# --------------------------------------------------------------------------- #
# entry points and output hygiene
# --------------------------------------------------------------------------- #


def test_entry_points_resolve_to_auth_adapters():
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["scripts"]
    assert scripts["aws-login-bridge"] == "jupyterlab_vault_extension.auth.cli:aws_login_bridge_main"
    assert scripts["azlogin"] == "jupyterlab_vault_extension.auth.cli:azlogin_main"
    assert scripts["auth-relay"] == "jupyterlab_vault_extension.auth.cli:auth_relay_main"
    import importlib
    for target in ("aws-login-bridge", "azlogin", "auth-relay"):
        module, _, attr = scripts[target].partition(":")
        assert callable(getattr(importlib.import_module(module), attr))
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    base = " ".join(project["dependencies"]).lower()
    assert "playwright" not in base and "textual" not in base and "rich" not in base
    extra = " ".join(project["optional-dependencies"]["azlogin"]).lower()
    assert "playwright" in extra and "textual>=0.80" in extra and "rich>=13" in extra


def test_auth_help_names_the_authentication_bridge_and_idle_turn_off(monkeypatch):
    code, out, err = _run_main(monkeypatch, ["auth", "--help"])
    assert code == 0
    assert "authentication bridge" in out
    assert "10 minutes without use" in out
    assert "turns it back on" in out


async def test_only_token_prints_the_cached_secret(jp_fetch, jp_serverapp, jp_http_port, monkeypatch):
    import jupyterlab_vault_extension.cli as jv_cli
    from jupyterlab_vault_extension.auth import bridge

    _write_three_profiles()
    secret = "ONLY-TOKEN-COMMAND-SECRET"
    bridge.TOKENS["portal"] = (secret, "eu-north-1")
    monkeypatch.setattr(jv_cli, "_found", (f"http://127.0.0.1:{jp_http_port}",
                                           jp_serverapp.identity_provider.token))
    code, out, err = await _run_cli(["auth", "profiles"])
    assert code == 0 and secret not in out and secret not in err
    code, out, err = await _run_cli(["auth", "auto-renew", "status"])
    assert code == 0 and secret not in out and secret not in err
    code, out, err = await _run_cli(["auth", "token", "portal"])
    assert code == 0 and out == secret + "\n" and err == ""
    files = []
    for base in (home_dir(), data_dir()):
        if base.exists():
            files += [p for p in base.rglob("*") if p.is_file()]
    for path in files:
        with contextlib.suppress(OSError, UnicodeDecodeError):
            assert secret not in path.read_text(), path
    log_path = Path(bridge._log_path())
    if log_path.exists():
        assert secret not in log_path.read_text()
    assert secret not in json.dumps(dict(os.environ))


# --------------------------------------------------------------------------- #
# subprocess helpers
# --------------------------------------------------------------------------- #


def _subprocess_env(tmp_path, port, token):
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
        "PYTHONPATH": os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH")) if p),
        "JUPYTER_PORT": str(port),
        "JUPYTERHUB_SERVICE_PREFIX": "/",
        "JUPYTER_TOKEN": token,
    })
    return env


async def _subprocess(argv, env=None):
    proc = await asyncio.create_subprocess_exec(
        *argv, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=30)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        raise AssertionError(f"{argv} timed out")
    return subprocess.CompletedProcess(argv, proc.returncode,
                                       out.decode(), err.decode())


def _tree_snapshot():
    roots = [home_dir()]
    for name in ("XDG_STATE_HOME", "XDG_CONFIG_HOME"):
        value = os.environ.get(name)
        if value:
            roots.append(Path(value))
    snapshot = {}
    for root in roots:
        if root.exists():
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    snapshot[str(path)] = path.read_bytes()
    return snapshot
