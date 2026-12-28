"""The auth routes seed the in-process vault client with the running server's identity."""

import asyncio
import contextlib
import http.server
import json
import os
import threading
import types

import pytest

from jupyterlab_vault_extension import cli as _cli
from jupyterlab_vault_extension.auth import bridge, handlers
from jupyterlab_vault_extension.vault import client as vault_client

from .auth_support import auth_env


class _Recorder(http.server.BaseHTTPRequestHandler):
    def _record(self, body):
        self.server.requests.append({
            "method": self.command,
            "path": self.path,
            "headers": dict(self.headers),
        })
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._record(b'{"initialized": true, "unlocked": true, "path": "/tmp/vault", "slots": []}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._record(b"{}")

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def _http_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _FakeServerApp:
    def __init__(self, info):
        self.info = info

    def server_info(self):
        return dict(self.info)


class _FakeWebApp:
    def __init__(self, settings):
        self.settings = settings

    def add_handlers(self, host, handlers):
        pass


def _clear_token_env(monkeypatch):
    for name in ("JUPYTER_SERVER_URL", "JUPYTER_SERVER_ROOT", "JUPYTERHUB_API_TOKEN",
                 "JPY_API_TOKEN", "JUPYTERHUB_SERVICE_PREFIX", "JUPYTER_PORT", "JUPYTER_TOKEN"):
        monkeypatch.delenv(name, raising=False)


def _authorization(headers):
    return next((value for key, value in headers.items() if key.lower() == "authorization"), None)


def _has_authorization(headers):
    return _authorization(headers) is not None


def test_seeded_tokenless_server_serves_vault_and_trigger_without_authorization(monkeypatch):
    monkeypatch.setattr(handlers, "_server_app", None)
    _clear_token_env(monkeypatch)
    monkeypatch.setattr(_cli, "_server_list", lambda: pytest.fail("jupyter server list must not run"))
    with _http_server() as server:
        port = server.server_address[1]
        web_app = _FakeWebApp({"base_url": "/", "serverapp": _FakeServerApp(
            {"port": port, "base_url": "/", "token": ""})})
        handlers.setup_auth_handlers(web_app)
        assert _cli._found is None
        monkeypatch.setattr(bridge, "renew_tick", lambda: "tick")
        assert handlers.run_renew_tick() == "tick"
        assert _cli._found == (f"http://127.0.0.1:{port}", None)
        assert vault_client.request("GET", "status")["unlocked"] is True
        _cli._trigger("passkey:run", {"nonce": "N"}, "label", "message")
    assert [r["path"] for r in server.requests] == [
        "/jupyterlab-vault-extension/vault/status",
        "/jupyterlab-notifications-extension/ingest",
    ]
    assert all(not _has_authorization(r["headers"]) for r in server.requests)


def test_seeded_identity_wins_over_a_two_token_server_list(monkeypatch, tmp_path):
    monkeypatch.setattr(handlers, "_server_app", None)
    _clear_token_env(monkeypatch)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "jupyter"
    fake.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' \\\n"
        "  '{\"port\": 9001, \"base_url\": \"/\", \"token\": \"TOKEN-A\"}' \\\n"
        "  '{\"port\": 9002, \"base_url\": \"/\", \"token\": \"TOKEN-B\"}'\n"
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    with pytest.raises(SystemExit) as exc:
        _cli._server()
    assert "cannot tell which server is the lab" in str(exc.value)
    _cli._forget_server()
    with _http_server() as server:
        port = server.server_address[1]
        web_app = _FakeWebApp({"base_url": "/lab", "serverapp": _FakeServerApp(
            {"port": port, "base_url": "/lab", "token": "RUNNING-TOKEN"})})
        handlers.setup_auth_handlers(web_app)
        assert _cli._found is None
        monkeypatch.setattr(bridge, "renew_tick", lambda: "tick")
        handlers.run_renew_tick()
        assert _cli._found == (f"http://127.0.0.1:{port}/lab", "RUNNING-TOKEN")
        vault_client.request("GET", "status")
        _cli._trigger("passkey:run", {"nonce": "N"}, "label", "message")
    assert [r["path"] for r in server.requests] == [
        "/lab/jupyterlab-vault-extension/vault/status",
        "/lab/jupyterlab-notifications-extension/ingest",
    ]
    assert [_authorization(r["headers"]) for r in server.requests] == [
        "token RUNNING-TOKEN", "token RUNNING-TOKEN"]


def test_handler_entries_seed_the_vault_client(monkeypatch):
    monkeypatch.setattr(handlers, "_server_app", None)
    _clear_token_env(monkeypatch)

    class Stub:
        current_user = "user"
        request = types.SimpleNamespace(method="GET")

        def __init__(self):
            self.replies = []

        def _reply(self, status, payload):
            self.replies.append((status, payload))

    with _http_server() as server:
        port = server.server_address[1]
        handlers.setup_auth_handlers(_FakeWebApp({"base_url": "/", "serverapp": _FakeServerApp(
            {"port": port, "base_url": "/", "token": ""})}))
        stub = Stub()
        asyncio.run(handlers.AuthHandler.get(stub, "missing"))
        assert _cli._found == (f"http://127.0.0.1:{port}", None)
        _cli._found = None
        stub.request.method = "POST"
        asyncio.run(handlers.AuthHandler.post(stub, "missing"))
        assert _cli._found == (f"http://127.0.0.1:{port}", None)
    assert stub.replies == [(404, {"error": "not found"}), (404, {"error": "not found"})]


def test_seed_uses_the_hub_token_and_skips_a_server_without_port(monkeypatch):
    monkeypatch.setattr(handlers, "_server_app", None)
    _clear_token_env(monkeypatch)
    handlers.setup_auth_handlers(_FakeWebApp({"base_url": "/user/me", "serverapp": _FakeServerApp(
        {"port": 9101, "base_url": "/user/me", "token": "SERVER-TOKEN"})}))
    handlers._seed_vault_client()
    assert _cli._found == ("http://127.0.0.1:9101/user/me", "SERVER-TOKEN")
    monkeypatch.setenv("JUPYTERHUB_API_TOKEN", "HUB-TOKEN")
    handlers._seed_vault_client()
    assert _cli._found == ("http://127.0.0.1:9101/user/me", "HUB-TOKEN")
    handlers._server_app = _FakeServerApp({"port": 0, "base_url": "/", "token": ""})
    handlers._seed_vault_client()
    assert _cli._found == ("http://127.0.0.1:9101/user/me", "HUB-TOKEN")


def test_no_seeding_without_serverapp(monkeypatch):
    monkeypatch.setattr(handlers, "_server_app", None)
    sentinel = ("http://127.0.0.1:65535/keep", "KEEP")
    monkeypatch.setattr(_cli, "_found", sentinel)
    handlers.setup_auth_handlers(_FakeWebApp({"base_url": "/"}))
    assert handlers._server_app is None
    handlers._seed_vault_client()
    assert _cli._found == sentinel
    monkeypatch.setattr(bridge, "renew_tick", lambda: "tick")
    assert handlers.run_renew_tick() == "tick"
    assert _cli._found == sentinel
