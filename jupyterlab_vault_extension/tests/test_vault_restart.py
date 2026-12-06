"""A server restart locks the vault: a new process refuses the key held before it.

Real processes against the real holders, so one process puts the key and the next
reads it. The owner marker is written before the key goes into the holder, so a clean
stop and a SIGKILL both leave the key refused.
"""

import contextlib
import json
import os
import subprocess
import sys

import pytest

from jupyterlab_vault_extension.vault import handlers, holders, service, store

from .test_vault_holders import gnupg_state, needs_gpg, needs_keyctl  # noqa: F401
from .test_vault_unlock import PASS, PRF, SECRET

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
UNLOCK = """
import sys
import time
from jupyterlab_vault_extension.vault import service

svc = service.VaultService()
if sys.argv[1] == "recovery":
    svc.unlock_recovery(sys.argv[2])
else:
    svc.unlock_passkey("cred-1", sys.argv[2])
print("ready", flush=True)
if sys.argv[3] == "hold":
    time.sleep(60)
"""
READ = """
import json
from jupyterlab_vault_extension.vault import holders, service, store

svc = service.VaultService()
status = svc.status()
vault_id = store.load(store.vault_path())["id"]
try:
    out = {"status": status, "read": svc.list_entries()}
except service.Locked as e:
    out = {"status": status, "locked": str(e)}
out["remaining_after"] = holders.select().remaining(vault_id)
print(json.dumps(out))
"""


@pytest.fixture(params=[
    pytest.param("memory", id="memory"),
    pytest.param("gpg-agent", id="gpg-agent", marks=needs_gpg),
    pytest.param("keyctl", id="keyctl", marks=needs_keyctl),
])
def restart_env(request, vault_env, monkeypatch):
    """The test vault on the holder named by the parameter, with its short /tmp state
    directory for gpg-agent."""
    if request.param == "gpg-agent":
        request.getfixturevalue("gnupg_state")
    monkeypatch.setenv(holders.ENV, request.param)
    monkeypatch.setattr(holders, "_selected", None)
    monkeypatch.setattr(holders, "_skipped", {})
    monkeypatch.setattr(holders, "_notice", None)
    yield request.param
    path = store.vault_path()
    if store.exists(path):
        with contextlib.suppress(Exception):
            holders.select().clear(store.load(path)["id"])


def _env():
    return dict(os.environ, PYTHONPATH=REPO)


def _run(script, *argv):
    return subprocess.run([sys.executable, "-c", script, *argv],
                          cwd=REPO, env=_env(), capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("unlock,secret", [("recovery", PASS), ("passkey", PRF)],
                         ids=["recovery", "passkey"])
@pytest.mark.parametrize("stop", ["exit", "kill"])
def test_a_new_process_refuses_the_key_held_before_it(restart_env, unlock, secret, stop):
    svc = handlers._service
    svc.init(PASS)
    svc.add_passkey("cred-1", "lab.example", "c2FsdA", PRF, None, {"current": PASS})
    svc.add("github/api", {"password": SECRET})
    svc.lock()

    proc = subprocess.Popen([sys.executable, "-c", UNLOCK, unlock, secret,
                             "hold" if stop == "kill" else "exit"],
                            cwd=REPO, env=_env(), stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "ready"
        if stop == "kill":
            proc.kill()
            assert proc.wait(timeout=30) == -9
        else:
            assert proc.wait(timeout=30) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    done = _run(READ)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout)
    status = out["status"]
    assert status["initialized"] is True
    assert status["unlocked"] is False
    assert status["remaining"] is None and status["remaining_seconds"] is None
    assert status["holder"]["capabilities"]["locks_on_restart"] is True
    assert status["holder"]["name"].split("/")[0] == restart_env
    # The key was refused, not used, and the first key-needing call cleared it.
    assert out["locked"] == "the vault is locked"
    assert out["remaining_after"] is None


def test_a_foreign_owner_marker_locks_the_vault(vault_env, monkeypatch):
    svc = handlers._service
    svc.init(PASS)
    svc.add("github/api", {"password": SECRET})
    real = service._process_identity
    monkeypatch.setattr(service, "_process_identity", lambda: "foreign")
    assert svc.status()["unlocked"] is False
    with pytest.raises(service.Locked, match="the vault is locked"):
        svc.read("github/api")
    monkeypatch.setattr(service, "_process_identity", real)
    svc.unlock_recovery(PASS)
    assert svc.read("github/api") == SECRET


def test_a_vault_with_no_owner_marker_reads_locked_not_an_error(vault_env):
    # An old vault file has no marker: it reads locked, and the next unlock writes one.
    svc = handlers._service
    svc.init(PASS)
    svc.add("github/api", {"password": SECRET})
    os.unlink(service._owner_path(svc._vault_id()))
    assert svc.status()["unlocked"] is False
    with pytest.raises(service.Locked, match="the vault is locked"):
        svc.read("github/api")
    svc.unlock_recovery(PASS)
    assert svc.read("github/api") == SECRET


def test_the_holder_in_use_says_a_restart_locks(restart_env):
    assert holders.describe(holders.select())["capabilities"]["locks_on_restart"] is True
