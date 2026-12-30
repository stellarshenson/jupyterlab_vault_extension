"""A minimal custom session helper leaves the bridge's state file operations to the bridge."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

HELPER = '''"""Minimal session helper: RENEW and note_state only."""
import json
import os

RENEW = 900


def note_state(profile, **fields):
    try:
        with open(STATE) as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    if not isinstance(state, dict):
        state = {}
    state.setdefault(profile, {}).update(fields)
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, "w") as f:
        json.dump(state, f, indent=2)
'''

SCRIPT = r'''
import json
import os
import urllib.error
from pathlib import Path

from jupyterlab_vault_extension.auth import bridge
from jupyterlab_vault_extension.vault import client

assert hasattr(bridge.helper, "RENEW") and hasattr(bridge.helper, "note_state")
assert not hasattr(bridge.helper, "_state_lock")
assert not hasattr(bridge.helper, "_write_state")
assert not hasattr(bridge.helper, "_refresh_disabled")
assert bridge.STATE.startswith(os.environ["AWS_LOGIN_BRIDGE_DATA_DIR"])
state_path = Path(bridge.STATE)
bridge.vault_unlocked = lambda: False


def no_vault(*args, **kwargs):
    raise client.NoVault("no vault", "no-vault")


client.request = no_vault


def state():
    return json.loads(state_path.read_text())


bridge.configure({
    "profile": "alpha", "method": "portal-token", "group": "Ops",
    "portal_account_id": "100000000004", "portal_role_name": "AWSAdministratorAccess",
    "portal_start_url": "https://d-0000000001.awsapps.com/start/",
    "region": "eu-north-1", "auto_renew": True,
})
assert state()["alpha"]["method"] == "portal-token"
assert state()["alpha"]["group"] == "Ops"
bridge.configure({"profile": "beta", "method": "static-vault", "vault_service": "svc/beta",
                  "group": "Ops", "region": "eu-north-1"})
assert state()["beta"]["added"] is True

assert bridge.rename("alpha", "gamma")["name"] == "gamma"
assert "alpha" not in state() and state()["gamma"]["method"] == "portal-token"
assert bridge.remove("beta") == {"removed": "beta"}
assert state()["beta"]["excluded"] is True
assert bridge.group_colour("Team", "mint")["colours"] == {"team": "mint"}
assert state()["__group_colours__"] == {"team": "mint"}

bridge._write_state({
    "off": {"refresh_token": False},
    "pending": {"refresh_delete_pending": True},
    "manual": {"auto_renew": False},
    "ok": {"refresh_token": True, "auto_renew": True},
})
assert bridge._refresh_disabled("off")
assert bridge._refresh_disabled("pending")
assert bridge._refresh_disabled("manual")
assert not bridge._refresh_disabled("ok")
assert not bridge._refresh_disabled("missing")
state_path.write_text("[]")
assert not bridge._refresh_disabled("off")

bridge._write_state({"gamma": {
    "added": True, "method": "portal-token", "group": "Ops", "auto_renew": True,
    "refresh_token": True, "refresh_delete_pending": True, "cache_token": False,
    "start_url": "https://d-0000000001.awsapps.com/start/",
}})


def unauthorized(*args, **kwargs):
    raise urllib.error.HTTPError("http://127.0.0.1:1/", 401, "Unauthorized", {}, None)


bridge.vault_unlocked = lambda: True
bridge.vault_token = lambda profile: ("ACCESS-TOKEN", "eu-north-1")
bridge.vault_refresh = lambda profile: json.dumps({"refresh_token": "REFRESH"})
bridge._cache_allowed = lambda *args: False
bridge.helper.role_credentials = unauthorized
bridge.helper.refresh_access_token = lambda bundle: ("NEW-ACCESS", {"refresh_token": "NEW"})
bridge.helper.store = lambda *args, **kwargs: None
last = dict(state()["gamma"])
try:
    bridge.renew("gamma", last)
except ValueError as e:
    assert "step=disable-guard" in str(e), str(e)
else:
    raise AssertionError("renew did not reach the disable guard")
after = state()["gamma"]
assert after["refresh_token"] is False and after["auto_renew"] is False
'''


def test_bridge_owns_state_io_with_a_minimal_custom_helper(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    bindir = tmp_path / "empty-bin"
    bindir.mkdir()
    helper = tmp_path / "custom-session-helper"
    helper.write_text(HELPER)
    env = dict(os.environ)
    for name in ("JUPYTER_SERVER_URL", "JUPYTER_SERVER_ROOT", "JUPYTERHUB_API_TOKEN",
                 "JPY_API_TOKEN", "JUPYTERHUB_SERVICE_PREFIX", "JUPYTER_PORT", "JUPYTER_TOKEN",
                 "AWS_LOGIN_BRIDGE_LOG_DIR", "AWS_LOGIN_BRIDGE_CACHE_FILE",
                 "AWS_LOGIN_BRIDGE_SESSION_CP", "AWS_LOGIN_BRIDGE_VAULT_CP"):
        env.pop(name, None)
    env.update({
        "HOME": str(home),
        "AWS_LOGIN_BRIDGE_HELPER": str(helper),
        "AWS_LOGIN_BRIDGE_DATA_DIR": str(tmp_path / "data"),
        "PYTHONPATH": os.pathsep.join(p for p in (str(ROOT), env.get("PYTHONPATH")) if p),
        "PATH": str(bindir),
    })
    result = subprocess.run([sys.executable, "-c", SCRIPT], env=env,
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
