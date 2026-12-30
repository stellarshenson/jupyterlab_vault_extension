"""Shared fixtures and data builders for the auth route and renewal tests."""

import contextlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

PASS = "correct horse battery staple"
TENANT = "11111111-2222-3333-4444-555555555555"
APP_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
START_URL = "https://d-0000000001.awsapps.com/start/"
ACCOUNT = "100000000004"
ROLE = "AWSAdministratorAccess"


def iso(offset_seconds=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)).isoformat(timespec="seconds")


def home_dir():
    return Path(os.environ["HOME"])


def data_dir():
    return home_dir() / ".cache" / "aws-authentication"


def legacy_dir():
    return home_dir() / ".local" / "state" / "aws-login-bridge"


def write_config(text):
    path = home_dir() / ".aws" / "config"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o600)
    return path


def write_state(state, base=None):
    directory = Path(base) if base else data_dir()
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    path = directory / "aws-login-bridge-state.json"
    path.write_text(json.dumps(state, indent=2))
    path.chmod(0o600)
    return path


def read_json(path):
    return json.loads(Path(path).read_text())


def profile_sections(*sections):
    return "\n\n".join(section.strip() for section in sections) + "\n"


def portal_section(name="portal", start_url=START_URL, region="eu-north-1"):
    return (f"[profile {name}]\nregion = {region}\n"
            f"portal_account_id = {ACCOUNT}\n"
            f"portal_role_name = {ROLE}\n"
            f"portal_start_url = {start_url}")


def saml_section(name="saml", region="eu-north-1"):
    return (f"[profile {name}]\nregion = {region}\n"
            f"azure_tenant_id = {TENANT}\n"
            f"azure_app_id_uri = {APP_ID}\n"
            f"azure_default_role_arn = arn:aws:iam::{ACCOUNT}:role/{ROLE}")


def static_section(name="static", service="static/svc", credential_process=None, region="eu-north-1"):
    cp = credential_process if credential_process is not None else f"aws-credential-vault {service}"
    return (f"[profile {name}]\nregion = {region}\n"
            f"credential_process = {cp}")


def state_snapshot():
    files = (
        home_dir() / ".aws" / "config",
        data_dir() / "aws-login-bridge-state.json",
        data_dir() / "cache.json",
        data_dir() / "usage.json",
    )
    return {str(path): path.read_bytes() if path.exists() else None for path in files}


def use_data_dir(monkeypatch, path):
    monkeypatch.setenv("AWS_LOGIN_BRIDGE_DATA_DIR", str(path))
    reset_bridge_module()


def reset_bridge_module():
    from jupyterlab_vault_extension.auth import bridge

    for cache in (bridge.TOKENS, bridge.SESSIONS, bridge.STATIC_KEYS, bridge.RENEWAL,
                  bridge.ASKED, bridge.WAITING, bridge.PENDING, bridge.COUNTED):
        cache.clear()
    if bridge._LOG is not None:
        for handler in list(bridge._LOG.handlers):
            with contextlib.suppress(Exception):
                handler.close()
    bridge._LOG = None
    bridge._select_state_location()


def key_ring():
    """A stand-in for keyctl() of the session helper: the user keys of @u in memory, each with its name as its id."""
    keys = {}

    def keyctl(*args, data=None):
        call, *rest = args
        if call == "padd":
            keys[rest[1]] = data
            return rest[1] + "\n"
        if call == "search":
            return rest[2] + "\n" if rest[2] in keys else None
        if call == "pipe":
            return keys.get(rest[0])
        if call == "unlink":
            return keys.pop(rest[0], None) and ""
        return ""

    return keyctl


@pytest.fixture(autouse=True)
def auth_env(_temporary_home, monkeypatch):
    """A fresh bridge state, caches and log redirection under this test's temporary HOME."""
    for name in ("AWS_LOGIN_BRIDGE_DATA_DIR", "AWS_LOGIN_BRIDGE_LOG_DIR", "AWS_LOGIN_BRIDGE_CACHE_FILE"):
        monkeypatch.delenv(name, raising=False)
    reset_bridge_module()
    from jupyterlab_vault_extension.auth import bridge

    monkeypatch.setattr(bridge.helper, "keyctl", key_ring())  # no test reaches the key ring of the user
    yield
    handlers = sys.modules.get("jupyterlab_vault_extension.auth.handlers")
    if handlers is not None:
        handlers.stop_renewal_loop()
    reset_bridge_module()


@pytest.fixture
def auth_vault(vault_env, monkeypatch):
    """A real unlocked VaultService behind the vault client and the bridge's CLI helpers."""
    from jupyterlab_vault_extension.auth import bridge
    from jupyterlab_vault_extension.vault import Vault, handlers, service
    from jupyterlab_vault_extension.vault import client

    svc = handlers._service
    svc.init(PASS)

    def request(method, action, body=None, params=None):
        table = {"GET": handlers._GET, "POST": handlers._POST, "PATCH": handlers._PATCH}[method]
        arg = (params or {}) if method == "GET" else (body or {})
        try:
            return table[action](svc, arg)
        except service.Locked as e:
            raise client.VaultLocked(str(e), "locked")
        except service.NotFound as e:
            raise client.VaultClientError(str(e), "entry-not-found")
        except service.Denied as e:
            raise client.VaultClientError(str(e), "denied")
        except service.Conflict as e:
            raise client.VaultClientError(str(e), "conflict")
        except service.Expired as e:
            raise client.VaultClientError(str(e), "expired")
        except service.VaultError as e:
            raise client.VaultClientError(str(e), "invalid")

    monkeypatch.setattr(client, "request", request)
    monkeypatch.setattr(bridge, "vault_unlocked", lambda: svc.status()["unlocked"])

    def write_entries(entries):
        entries = list(entries)
        first = entries[0]["name"] if entries else "vault"
        profile = first.split("/", 1)[-1]
        try:
            category = bridge.helper.vault_category(profile)
        except (OSError, AttributeError):
            category = ""
        if category:
            entries = [{**e, "fields": {**e["fields"], "category": category}} for e in entries]
        vault = Vault()
        for item in entries:
            fields = item["fields"]
            try:
                vault.add(item["name"], **{"category": "infrastructure", **fields})
            except client.VaultClientError as e:
                if e.code != "conflict":
                    raise
                vault.edit(item["name"], **fields)

    def delete_entry(name):
        try:
            Vault().delete(name)
            return True
        except client.VaultClientError:
            return False

    monkeypatch.setattr(bridge.az, "write_vault_entries", write_entries)
    monkeypatch.setattr(bridge, "_delete_vault_entry", delete_entry)
    yield svc
