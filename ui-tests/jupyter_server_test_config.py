"""Server configuration for integration tests.

!! Never use this configuration in production because it
opens the server to the world and provide access to JupyterLab
JavaScript objects through the global window variable.
"""
import os
from tempfile import mkdtemp

from jupyterlab.galata import configure_jupyter_server

# One folder per server, set by start-servers.js. A bare `jlpm start` has its own.
_SCRATCH = os.environ.get("JUPYTER_TEST_SCRATCH") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".tmp-workers", "0"
)

# Auth bridge test state: a temporary HOME under the suite's swept scratch dir, so
# no synthetic profile, state or cache touches the developer's ~/.aws or
# ~/.cache/aws-authentication. The seed is also what the server loads into its
# token cache at start-up; keep it in lockstep with ui-tests/tests/auth.spec.ts.
_AUTH_HOME = os.path.join(_SCRATCH, ".tmp-passkey-state", "auth-home")
_AUTH_DATA = os.path.join(_AUTH_HOME, ".cache", "aws-authentication")
os.environ["HOME"] = _AUTH_HOME
os.environ["AWS_LOGIN_BRIDGE_DATA_DIR"] = _AUTH_DATA
os.makedirs(os.path.join(_AUTH_HOME, ".aws"), exist_ok=True)
os.makedirs(_AUTH_DATA, exist_ok=True)
with open(os.path.join(_AUTH_HOME, ".aws", "config"), "w") as _f:
    _f.write(
        """[profile portal-cached]
region = eu-north-1
portal_account_id = 100000000004
portal_role_name = AWSAdministratorAccess
portal_start_url = https://acct.portal.eu-north-1.app.aws/start/

[profile portal-bare]
region = eu-north-1
portal_account_id = 100000000004
portal_role_name = AWSAdministratorAccess
portal_start_url = https://bare.portal.eu-north-1.app.aws/start/

[profile saml-one]
region = eu-north-1
azure_tenant_id = 11111111-2222-3333-4444-555555555555
azure_app_id_uri = api://app
azure_default_role_arn = arn:aws:iam::100000000004:role/AWSAdministratorAccess
azure_default_duration_hours = 12

[profile static-one]
region = eu-north-1
credential_process = aws-credential-vault static/svc
"""
    )
with open(
    os.path.join(_AUTH_DATA, "aws-login-bridge-state.json"), "w"
) as _f:
    _f.write(
        """{
  "portal-cached": {
    "token": true,
    "auto_renew": false,
    "expires": "2099-01-01T00:00:00+00:00",
    "issued": "2026-01-01T00:00:00+00:00",
    "sso_region": "eu-north-1",
    "start_url": "https://acct.portal.eu-north-1.app.aws/start/",
    "cache_token": true,
    "group": "Demo",
    "setup_link": "",
    "method": "portal-token"
  },
  "portal-bare": {
    "token": false,
    "group": "Ops",
    "method": "portal-token",
    "cache_token": false
  },
  "saml-one": {
    "method": "saml-passkey",
    "group": "Dev",
    "expires": "2099-01-01T00:00:00+00:00",
    "issued": "2026-01-01T00:00:00+00:00",
    "cache_token": false,
    "vault_synced": true
  },
  "static-one": {
    "added": true,
    "method": "static-vault",
    "group": "Dev"
  }
}
"""
    )
with open(os.path.join(_AUTH_DATA, "cache.json"), "w") as _f:
    _f.write(
        '{"portal-cached": {"kind": "portal-token", '
        '"token": "SYNTHETIC-PORTAL-TOKEN", "sso_region": "eu-north-1"}}\n'
    )

configure_jupyter_server(c)
# The test server's own settings folder, so no settings write from a spec reaches the
# developer's ~/.jupyter/lab/user-settings.
c.LabApp.user_settings_dir = mkdtemp(prefix="galata-settings-")

# The default settings as JupyterLab ships them: this folder does not exist, so the
# overrides.json and overrides.d of this computer's JupyterLab do not change them.
c.LabApp.app_settings_dir = os.path.join(_SCRATCH, "app-settings")

# The copy that start-servers.js made of the lab extensions that the suite needs. A bare
# `jlpm start` has no copy and serves the installed ones.
if os.environ.get("JUPYTER_TEST_LABEXTENSIONS"):
    c.LabApp.labextensions_path = [os.environ["JUPYTER_TEST_LABEXTENSIONS"]]

# The server extensions that CI has: this one, its dependency and those of JupyterLab.
# start-servers.js sets JUPYTER_NO_CONFIG, so the files that enable them are not read.
c.ServerApp.jpserver_extensions = {
    "jupyterlab_vault_extension": True,
    "jupyterlab_notifications_extension": True,
    "jupyter_lsp": True,
    "jupyter_server_terminals": True,
    "notebook_shim": True,
}

# configure_jupyter_server pins port 8888 with port_retries=0, so the server dies
# rather than move when that port is taken - which is what stopped this suite running
# beside a developer's own lab. Kept in lockstep with start-servers.js, which sets the
# same variable for each server and for the worker that drives it.
#
# `or`, not a get() default: an exported-but-empty JUPYTER_TEST_PORT must mean the same
# thing on both ends. JavaScript's `||` reads "" as absent and falls back to 8888, so a
# get("...", "8888") here would raise ValueError on the empty string and kill the server
# while Playwright happily waited on 8888 - the two halves of one knob disagreeing.
c.ServerApp.port = int(os.environ.get("JUPYTER_TEST_PORT") or "8888")

# Point the passkey relay dir at a path the Playwright test process can read back, so
# the tests can assert on the file the server writes (the full command -> WebAuthn
# ceremony -> POST -> server-write chain).
#
# Assigned unconditionally rather than setdefault: cli.spec.ts forces this same path
# into the CLI's environment, so honouring an external override here would move the
# server's writes while the CLI kept polling the old path - every test then failing at
# its timeout with a message blaming the click. One end of a relay cannot be
# overridable while the other is pinned; the override it used to advertise never worked.
os.environ["JUPYTERLAB_PASSKEY_RELAY_DIR"] = os.path.join(_SCRATCH, ".tmp-passkey-relay")

# Pin the shm backend for the whole suite. The tests assert on the file the server
# writes, which the keyctl backend never produces, and keyctl is absent on some CI
# runners - so a deterministic file backend is what makes these assertions portable.
# cli.spec.ts forces the same value into the CLI's environment; both ends must agree
# on the backend just as they must agree on the relay dir. The keyctl backend is
# covered by the pytest suite (test_relay.py), not here.
os.environ["JUPYTERLAB_PASSKEY_RELAY_BACKEND"] = "shm"

# Uncomment to set server log level to debug level
# c.ServerApp.log_level = "DEBUG"

# The vault: a throwaway vault file (its directory is emptied before each vault test)
# and state dir, and the process memory holder pinned so a run never touches this host's kernel
# keyring or a gpg-agent. The keyctl and gpg-agent holders are covered by pytest
# (test_vault_holders.py).
os.environ["JUPYTERLAB_PASSKEY_VAULT"] = os.path.join(_SCRATCH, ".tmp-passkey-vault", "vault.json")
os.environ["XDG_STATE_HOME"] = os.path.join(_SCRATCH, ".tmp-passkey-state")
os.environ["JUPYTERLAB_PASSKEY_VAULT_HOLDER"] = "memory"
