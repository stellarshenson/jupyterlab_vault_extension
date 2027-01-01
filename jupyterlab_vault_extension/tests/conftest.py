"""Shared fixtures for the server + CLI unit tests.

The relay now has two backends (keyctl and shm) chosen once per process and cached
in a module global. A test process would otherwise inherit whichever backend the
first test resolved, so every test resets that cache here and pins a backend: shm by
default - the existing suite asserts file behaviour - and keyctl only for the tests
marked `@pytest.mark.keyctl`, which exercise the kernel-keyring path directly.
"""

import pytest

from jupyterlab_vault_extension import cli, relay


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "keyctl: run this test against the keyctl backend, not shm"
    )
    config.addinivalue_line(
        "markers", "production_kdf: run this test at the production Argon2id cost"
    )


@pytest.fixture(autouse=True)
def _relay_backend(request, monkeypatch):
    # Reset the per-process cache so each test's backend choice is honoured rather
    # than the first test's, and so the fallback warning fires afresh where tested.
    monkeypatch.setattr(relay, "_backend_cache", None)
    monkeypatch.setattr(relay, "_warned", False)
    # And the found server, which the CLI keeps for the rest of its process.
    monkeypatch.setattr(cli, "_found", None)
    # main() fills this recorder in --json mode; a test that calls a command directly
    # starts in text mode, whatever a test before it left behind.
    monkeypatch.setattr(relay, "SAY_LINES", None)
    # Start from an environment that names no Jupyter server, so the developer's own
    # lab never decides which server record a test picks.
    for name in ("JUPYTER_SERVER_URL", "JUPYTER_SERVER_ROOT", "JUPYTERHUB_API_TOKEN",
                 "JPY_API_TOKEN", "JUPYTERHUB_SERVICE_PREFIX", "JUPYTER_PORT"):
        monkeypatch.delenv(name, raising=False)
    if request.node.get_closest_marker("keyctl"):
        monkeypatch.setenv("JUPYTERLAB_PASSKEY_RELAY_BACKEND", "keyctl")
    else:
        monkeypatch.setenv("JUPYTERLAB_PASSKEY_RELAY_BACKEND", "shm")
    yield


@pytest.fixture(autouse=True)
def _temporary_home(tmp_path, monkeypatch):
    """Every test runs with HOME, XDG_CONFIG_HOME, XDG_STATE_HOME and AWS_CONFIG_FILE
    under tmp_path. The first call of any entry point migrates the old helper names in
    the global git and AWS configuration, so no test may reach the real files."""
    home = tmp_path / "isolated-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(home / ".aws" / "config"))


@pytest.fixture(autouse=True)
def _cheap_argon2(request, monkeypatch):
    """The lowest Argon2id cost for the slots this process writes: the suite derives over
    2000 keys. Only the tests marked `@pytest.mark.production_kdf` check the cost."""
    from jupyterlab_vault_extension.vault import store

    if not request.node.get_closest_marker("production_kdf"):
        monkeypatch.setattr(store, "ARGON2", {"m": 8, "t": 1, "p": 1})


@pytest.fixture
def vault_env(tmp_path, monkeypatch):
    """A throwaway vault: its own file, state and relay dirs, the process memory holder
    (never the host's real keyring or agent), a fresh server-side service, and a cheap
    Scrypt for the helpers that fabricate old slots."""
    from jupyterlab_vault_extension.vault import handlers, holders, store

    monkeypatch.setenv("JUPYTERLAB_PASSKEY_VAULT", str(tmp_path / "vault" / "vault.json"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("JUPYTERLAB_PASSKEY_RELAY_DIR", str(tmp_path / "relay"))
    monkeypatch.setenv(holders.ENV, "memory")
    monkeypatch.setattr(holders, "_selected", None)
    monkeypatch.setattr(holders, "_skipped", {})
    monkeypatch.setattr(holders, "_notice", None)
    monkeypatch.setattr(store, "SCRYPT", {"n": 2**10, "r": 8, "p": 1})
    monkeypatch.setattr(handlers, "_service", handlers.VaultService())
    yield tmp_path
    # Wipe the key and stop its timer, so the holder - and its locked page - is freed
    # rather than kept alive for its 240-minute timer; with a 64 KiB memlock limit the
    # leftover pages starve the mlock tests that run later.
    held = holders._selected
    if isinstance(held, holders.MemoryHolder) and held._vault_id is not None:
        held.clear(held._vault_id)
