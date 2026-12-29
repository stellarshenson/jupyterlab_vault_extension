# Universal onboarding and fresh-HOME self-service

Configure the AWS login bridge and its login methods from a fresh HOME, through `jupyterlab-vault auth` or the Authentication tab, with no manual file edits. Full route, page and CLI contracts: [bridge.md](bridge.md).

## Contents

- [Requirements and package layout](#requirements-and-package-layout)
- [Bundled portable helpers and resolution](#bundled-portable-helpers-and-resolution)
- [Fresh HOME from scratch](#fresh-home-from-scratch)
- [CLI self-service](#cli-self-service)
- [Page self-service](#page-self-service)
- [Opening the Authentication tab](#opening-the-authentication-tab)
- [Method quickstarts](#method-quickstarts)
- [Missing optional pieces](#missing-optional-pieces)
- [Testing with a temporary HOME](#testing-with-a-temporary-home)

## Requirements and package layout

- Python >= 3.12 and the `jupyterlab_vault_extension` package with its Authentication tab, extension auth routes and `jupyterlab-vault auth` CLI; the `azlogin` optional extra adds `playwright`, `textual>=0.80`, `rich>=13`; tests add `pytest`
- `jupyterlab-vault` CLI and Python package for vault reads/writes; `keyctl` optional for the session helper's keyring cache; Chrome at `/opt/google/chrome/chrome` (or `AZLOGIN_CHROME`, or `google-chrome` on PATH) for `azlogin`
- script entry points: `jupyterlab-vault = jupyterlab_vault_extension.cli:main` (with the `auth` command group); `azlogin = jupyterlab_vault_extension.auth.cli:azlogin_main` is the optional extra; `aws-login-bridge = jupyterlab_vault_extension.auth.cli:aws_login_bridge_main` and `auth-relay = jupyterlab_vault_extension.auth.cli:auth_relay_main` remain compatibility aliases for the same routes and commands
- extension files: `jupyterlab_vault_extension/auth/bridge.py`, `handlers.py`, `cli.py`, `client.py`, `page.py`, `relay.py`, `azlogin.py`; skill files: `.agents/skills/aws-authentication/SKILL.md`, `references/`, `scripts/aws-session-credential-vault`, `scripts/aws-credential-vault`, `scripts/auth-relay-browser`; tests: `jupyterlab_vault_extension/tests/test_auth_*.py`, browser specs `ui-tests/tests/auth.spec.ts`
- skill guides: `SKILL.md`, `references/bridge.md`, `references/onboarding.md`, `references/access-portal.md`, `references/azure-saml.md`, `references/static-vault.md`, `references/azlogin.md`, `references/auth-relay.md`, `references/testing.md`

## Bundled portable helpers and resolution

- `scripts/aws-session-credential-vault`: executable (`#!/usr/bin/env python3`), portable session `credential_process` helper; reads and writes bridge state under the selected state path: legacy `~/.aws/aws-login-bridge-state.json` in place while legacy data exists and no new state exists (and `AWS_LOGIN_BRIDGE_DATA_DIR` is unset), otherwise `~/.cache/aws-authentication` (`AWS_LOGIN_BRIDGE_DATA_DIR` override); it carries no migration code; defaults to `~/.aws` helper paths only if present, otherwise resolves tools from the environment then PATH: `keyctl` via `AWS_LOGIN_BRIDGE_KEYCTL`, `jupyterlab-vault` via `AWS_LOGIN_BRIDGE_VAULT_CLI`; embedded Python runs `sys.executable`
- `scripts/aws-credential-vault`: executable (`#!/usr/bin/env bash`), portable static-key `credential_process` helper; `jupyterlab-vault` via `AWS_LOGIN_BRIDGE_VAULT_CLI` then PATH, Python via `AWS_LOGIN_BRIDGE_PYTHON`, `PYTHON` then PATH; runs `vault exec --caller "aws · <profile>" --env AK=... --env SK=... -- python -I -c ...`
- bridge helper resolution `resolve_helper(env_name, name)` tries in order: environment override, existing `~/.aws/<name>`, bundled `scripts/<name>`; returns bundled path if none exists; a stale installed `~/.aws/aws-session-credential-vault` that differs from the bundled script and carries the helper signature is atomically replaced from `scripts/aws-session-credential-vault` mode 0700 when the auth routes start (or when the session helper is loaded), and if replacement fails `resolve_helper` skips that stale copy for the bundled script
- env overrides: `AWS_LOGIN_BRIDGE_HELPER` (session helper module loaded for renewal), `AWS_LOGIN_BRIDGE_SESSION_CP` (session `credential_process` path), `AWS_LOGIN_BRIDGE_VAULT_CP` (static `credential_process` path); `AWS_LOGIN_BRIDGE_DATA_DIR` (data directory; skips legacy path selection and all migration), `AWS_LOGIN_BRIDGE_CACHE_FILE` (cache file), `AWS_LOGIN_BRIDGE_LOG_DIR` (log directory)
- the `configure` command and the `configure` auth route write the resolved helper path into `credential_process`, so a fresh HOME gets a working absolute path even when `~/.local/bin` is off PATH (a conda environment can leave it off PATH)
- existing helpers in `~/.aws` take precedence when present, except a stale session helper copy refreshed at startup; a custom session helper without the bundled helper signature and the static vault helper stay untouched; removing the `~/.aws` copies makes the bundled scripts active; to refresh a stale installed session helper without a restart, copy `scripts/aws-session-credential-vault` over the installed file; while unmigrated, new CLI and helper processes share the legacy paths in place with a running Jupyter server and never move files; migration runs only on the explicit `jupyterlab-vault auth migrate` command

## Fresh HOME from scratch

- no `~/.aws` directory: the auth routes start normally, `GET /jupyterlab-vault-extension/auth/profiles` returns `[]` and `GET .../auth/config-candidates` returns `{"profiles": []}`, and no `~/.aws` directory is created until a write
- first CLI `configure` creates `~/.aws` mode 0700, config file mode 0600 and state file mode 0600 under `~/.cache/aws-authentication` (mode 0700); later edits keep the existing file mode
- first AWS bridge `Add configuration` creates the same files with the same modes, saves the profile and renders it without any manual file edit
- empty state file yields `{}` state; empty config yields no candidates; missing config/state are both valid answers, not errors
- state entry created by `configure`/`POST .../auth/configure`: `added: true`, `method`, `setup_link`, `auto_renew`, `group`, `vault_category` and `cache_token` when given; config entry carries the method keys and resolved `credential_process`
- tests use synthetic fixtures and a temporary HOME; see [Testing with a temporary HOME](#testing-with-a-temporary-home)

## CLI self-service

Every bridge action is a `jupyterlab-vault auth` subcommand; details and flags: [bridge.md Command line](bridge.md#command-line). Minimal bootstrap from a fresh HOME:

```bash
jv="jupyterlab-vault auth"

$jv configure --profile acme-dev --method portal-token --region eu-north-1 \
  --portal-account-id 111122223333 --portal-role-name AWSAdministratorAccess \
  --portal-start-url https://d-xxxxxxxxxx.awsapps.com/start/ --group Acme
$jv configure --profile acme-prod-saml --method saml-passkey --region eu-west-1 --group Acme \
  --azure-tenant-id 11111111-2222-3333-4444-555555555555 \
  --azure-app-id-uri aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee \
  --azure-default-username user@example.com --azure-vault-service azure/example \
  --azure-default-role-arn arn:aws:iam::100000000003:role/AdministratorAccess
$jv configure --profile acme-prod-az --method saml-azlogin --region eu-west-1 --group Acme \
  --azure-tenant-id 11111111-2222-3333-4444-555555555555 \
  --azure-app-id-uri aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee \
  --azure-default-username user@example.com --azure-vault-service azure/example \
  --azure-default-role-arn arn:aws:iam::100000000003:role/AdministratorAccess
$jv configure --profile acme-static --method static-vault --vault-service acme-static --group Acme
$jv set acme-dev --cache on --auto-renew on --group "Acme dev"
$jv profiles --json
$jv logs --lines 50
```

- `configure` requires `--group` and accepts every field of the chosen method, `--cache on|off`, `--region`, `--setup-link`, `--auto-renew`/`--no-auto-renew`, `--vault-category`; invalid input exits 1 with one-line error and writes no config or state
- `set` updates an active profile field by field, keeping omitted method/setup-link fields; `cache P on|off` toggles the Token cache; `auto-renew status|on|off|enable|disable|now` controls renewal; `sign-in`, `saml`, `portal`, `renew`, `token`, `logs`, `candidates`, `profiles`, `remove`, `rename`, `migrate` complete the surface
- every command calls its extension auth route under `<base>/jupyterlab-vault-extension/auth/`; the Jupyter server must be running with the extension loaded
- `logs` reads the selected bridge log directly (`~/.cache/aws-authentication/bridge.log` by default; `~/.local/state/aws-login-bridge/bridge.log` while legacy paths are active - see next) (default 100 lines across daily rotations oldest to newest); `logs --path` prints the selected path; a missing log prints a short path message and exits 0
- bridge state, cache and logs default under `~/.cache/aws-authentication/` (mode 0700, files 0600; override `AWS_LOGIN_BRIDGE_DATA_DIR`); while legacy regular data exists (`~/.aws/aws-login-bridge-state.json` or `.lock`, or any regular file under `~/.local/state/aws-login-bridge/`, including any existing `bridge-legacy.log`; `/tmp/aws-login-bridge.log` is not read or copied) and `~/.cache/aws-authentication/aws-login-bridge-state.json` does not exist and `AWS_LOGIN_BRIDGE_DATA_DIR` is unset, the auth routes and session helper use the legacy paths in place (`~/.aws` state and lock, `~/.local/state/aws-login-bridge` cache and log unless `AWS_LOGIN_BRIDGE_LOG_DIR`/`AWS_LOGIN_BRIDGE_CACHE_FILE` override) and never move files, so a running Jupyter server and new processes share the same state, lock, cache and log; an existing new state file wins over legacy data; a fresh HOME uses the new `~/.cache` paths; migration runs only on the explicit `jupyterlab-vault auth migrate` command: regular legacy files move with bytes kept and each moved file set to mode 0600 (data dir 0700, EXDEV fallback), destination conflicts leave the legacy file in place with a secret-free warning, `AWS_LOGIN_BRIDGE_LOG_DIR` skips log files and `AWS_LOGIN_BRIDGE_CACHE_FILE` skips `cache.json`, while `AWS_LOGIN_BRIDGE_DATA_DIR` skips all migration so an override never touches paths under HOME
- `token` prints the cached secret held by the running Jupyter server process through `GET .../auth/token?profile=P`; uncached or unreachable exits 1 with a terse one-line message; default prints only the secret (portal raw token or compact credentials JSON), `--json` prints the route object
- `configure` and `set` return the resulting profile; `profiles --json` matches the `profiles` route; automation can use `--json` outputs without parsing prose

## Page self-service

- open the AWS bridge view in the Authentication tab (`<base>/jupyterlab-vault-extension/auth/page?view=aws`), with no selection to see the dashboard, or `#config` to jump to the configuration screen; the view header is `AWS Authentication Bridge`; with zero profiles the dashboard shows `#dash-empty` with `No profiles yet` and `Open CONFIG in the footer to add a profile.` instead of `All profiles with a group are signed in.` or the select-an-account hint; with profiles but no group it shows `No configured profiles` and `Open CONFIG in the footer and set a group.`; when some profiles have a group and others have none, Needs attention ends with one line, `1 profile without a group - set it in CONFIG.` or `<n> profiles without a group - set it in CONFIG.`
- a new portal profile with default auto-renew on and no stored token or session shows Session auto-renew state `Not started - approve Auto-renew to keep renewing after the portal session ends` while the switch stays unchecked
- `Add configuration` opens the inline form: pick or type a profile name (existing config candidates are offered, with their prefill fields), pick the authentication method from the four methods, fill the method fields, pick or type a group (required), click Add; the view posts `POST .../auth/configure` with XSRF, reloads profiles and candidates, shows the new profile in Configuration and the sidebar, and closes/clears the form
- a profile without a group is `UNCONFIGURED`, stands first in Configuration and is absent from the sidebar and the dashboard, which shows only the number of such profiles, until a group is saved with Save or `jupyterlab-vault auth set P --group G`
- an existing profile row expands to edit method, setup link, auto-renew, group and region; Save marks the row clean, Rename edits inline, Remove arms a 4-second confirmation and removes only the bridge entry; no `window.prompt`/`confirm`/`alert` dialogs are used
- every input is a labelled combobox or field with a native tooltip; no `<select>` or `<datalist>`; no manual file editing is needed for any supported method
- per-page behaviour and validation: [bridge.md Page](bridge.md#page-side-panel-dashboard-and-master-view), [Routes](bridge.md#routes)

## Opening the Authentication tab

- the auth routes run inside the JupyterLab server with the extension; there is no bridge server, port or detached process to start, stop or reuse
- open the Authentication tab from the vault panel authentication button (shield with checkmark, title `Open authentication`) or from the command palette category `Authentication` with `Open authentication`, `Open AWS bridge`, `Open SAML bridge` or `Open OAuth bridge`; the chooser card `AWS Authentication Bridge` opens the AWS bridge view
- the page address is `<base>/jupyterlab-vault-extension/auth/page?view=aws` (`?profile=<p>` selects a profile; `#config` opens configuration; `chooser`, `saml` and `oauth` are the other views)
- while unmigrated, the running Jupyter server and new processes share legacy state, lock, cache and log; to move it, run `jupyterlab-vault auth migrate` on explicit request
- `jupyterlab-vault auth sign-in P` opens or prints the sign-in URL without needing the Authentication tab; in a non-graphical session it prints the URL for copying

## Method quickstarts

| Method | Profile keys | Sign-in | Detail |
|---|---|---|---|
| `portal-token` | `portal_account_id`, `portal_role_name`, optional `portal_start_url`, `region`, resolved session `credential_process` | AWS bridge view Sign in opens Setup link or start URL; click `AWS portal to lab` bookmarklet on access portal | [access-portal.md](access-portal.md) |
| `saml-passkey` | `azure_tenant_id`, `azure_app_id_uri`, `azure_default_username`, `azure_vault_service`, `azure_default_role_arn`, `region`, resolved session `credential_process` | AWS bridge view Sign in opens Azure SAML URL; passkey on user machine; click `AWS SAML to lab` bookmarklet or paste SAMLResponse | [azure-saml.md](azure-saml.md) |
| `saml-azlogin` | same SAML keys, password plus phone MFA | run `azlogin P` outside the extension; no passkey | [azure-saml.md](azure-saml.md), [azlogin.md](azlogin.md) |
| `static-vault` | `vault_service` (defaults profile name), optional `region`, resolved static `credential_process`; vault entry `aws/<vault_service>` | none (external static key) | [static-vault.md](static-vault.md) |

- Azure SAML sign-in asks for the maximum session duration the role allows (12 h cap, stepping down whole hours); no duration config; legacy `azure_default_duration_hours` and `azure_default_remember_me` keys are ignored and dropped when the profile section is written

## Missing optional pieces

- absent `~/.aws/config` or state: `profiles()` returns `[]`, `config_candidates()` returns `{"profiles": []}`, `read_state()` returns `{}`, the extension still loads and creates no `~/.aws`
- missing helper env override path: falls back to existing `~/.aws` helper, then bundled `scripts/` helper; absent env override does not fail
- absent `keyctl`: `keyctl_bin()` returns `None`, keyring cache read/store return `None`, and the session helper proceeds to the vault
- absent `jupyterlab-vault` CLI: both helpers exit 1 with one-line `jupyterlab-vault not found; install it or set AWS_LOGIN_BRIDGE_VAULT_CLI` (or `...; install it or set ...`) and no traceback
- absent `jupyterlab-vault` Python package: bridge `vault_unlocked()` returns `False`; `azlogin` vault write exits 1 with one line `jupyterlab-vault Python package is not installed; install jupyterlab-vault`; session helper renewal exits 1 with one terse line; no traceback and no secret
- locked vault: renewal exits 1 with one line `the vault stayed locked` and leaves state unchanged; helper prints sign-in guidance; unlock first for detached `azlogin`
- browser open failure: `open_in_browser` returns `False` or `sign-in` prints the URL; `auto-renew enable` prints `could not open the approval page in the browser; use the Auto-renew switch on the bridge page` and clears pending login
- unreadable optional vault entries: caches clear and reads return `None`; missing vault entry is treated as no cache rather than an exception
- state/config/lock writes create `~/.aws` 0700 and files 0600 on a fresh HOME; no partial corrupt state, no traceback and no secret leakage in error paths

## Testing with a temporary HOME

- tests isolate every auth run in a temporary HOME with synthetic config/state and bundled helper scripts; they never read or write the real `~/.aws/config`, `~/.cache/aws-authentication`, `~/.aws/credentials` or vault entries
- the extension auth suite lives in `jupyterlab_vault_extension/tests/test_auth_*.py` and runs against the Jupyter server test harness; compile and run from the extension repository:

```bash
python3 -m py_compile jupyterlab_vault_extension/auth/bridge.py jupyterlab_vault_extension/auth/handlers.py \
  jupyterlab_vault_extension/auth/cli.py jupyterlab_vault_extension/auth/page.py \
  jupyterlab_vault_extension/auth/relay.py jupyterlab_vault_extension/auth/azlogin.py
python3 -m pytest -q jupyterlab_vault_extension/tests/test_auth_*.py
```

- the original home skill suite under `~/.agents/skills/aws-authentication` remains the behaviour baseline; run `python3 -m pytest -q` there with zero failures and zero skips; full fixture and coverage details: [testing.md](testing.md)
