# azlogin

`azlogin <profile>` drives headless Chrome through the Azure AD sign-in of an Azure SAML profile, captures the SAML assertion, calls `sts:AssumeRoleWithSAML`, writes the session to the passkey vault, entries `aws-session/<profile>` and `aws-session-token/<profile>` in the profile's vault category, and records the session in bridge state so the AWS bridge view in the `Authentication tab` (`<base>/jupyterlab-vault-extension/auth/page?view=aws`) shows Signed in or Expired once the profile has a group (see [azure-saml.md](azure-saml.md)). Works for password plus phone MFA; stalls on a passkey-only account (use the AWS bridge view in the Authentication tab, see [azure-saml.md](azure-saml.md)).

## Flow

Username from `~/.aws/config` → password from the vault entry in `azure_vault_service` → push MFA, number shown → approve on phone → SAML → assume-role → session written to the vault. Verify: `aws sts get-caller-identity --profile <profile>`.

- Real terminal → Textual TUI (stage progress, code popup)
- No TTY (agent-driven) → plain text, number relayed via `/tmp/azlogin-number.txt`
- vault category is the one chosen for the profile in the Authentication tab AWS bridge (`jupyterlab-vault auth set P --vault-category C`), for new entries `infrastructure` when none is chosen; session writes reuse the same vault writer as the bridge (`write_session_to_vault`) and store only the two session entries
- after the vault write, `azlogin` loads the session helper in bridge order (env `AWS_LOGIN_BRIDGE_HELPER`, existing `~/.aws/aws-session-credential-vault`, bundled `scripts/aws-session-credential-vault`), replaces the helper keyring cache `aws-session-cache:<p>`, which a custom helper without `store` does not have, and records `role`, `expires`, `expires_estimated: false`, `issued` and `vault_synced: true` for the profile in bridge state; a state write failure prints one terse line `azlogin: bridge state not updated (<type>)` to stderr and still returns the credentials

## Vault unlock

`azlogin` reads the password with `jupyterlab-vault vault get` (`my-vault` skill).

- Vault unlocked (4 h after an unlock) → silent
- Vault locked → notification in the JupyterLab tab, starting `aws-authentication · <profile>` → click → passkey prompt → unlocked 4 h
- Agent-driven or detached azlogin: run `jupyterlab-vault vault unlock --caller "aws-authentication · <profile>"` in the foreground first. A detached azlogin on a locked vault waits 120 s for a click on a notification nobody expects, then aborts before Chrome starts
- No passkey available: `jupyterlab-vault vault unlock --caller "aws-authentication · <profile>" --recovery --in-browser`, then `azlogin <profile>`
- Vault writes (`write_vault_entries`) send entries on stdin to a Python interpreter that can import `jupyterlab_vault_extension`: the running interpreter when it can, else the interpreter behind the `jupyterlab-vault` launcher shebang, else `python3`/`python` on PATH probed with `-I`; when no package exists it exits 1 with one terse line `jupyterlab-vault Python package is not installed; install jupyterlab-vault`, never a traceback or secret; an unrunnable interpreter raises a terse SystemExit and a vault error surfaces only the last stderr line (max 300 chars)

## MFA methods

- `--method push` (default) - Azure shows a number; approve on phone. Number relayed (text mode) or shown in the TUI row
- `--method code` - read the 6-digit code from Authenticator, type it in the TUI popup (or write `--code-file` in text mode). Driver navigates number screen → "I can't use my Authenticator app" → "Use a verification code" → code entry; re-prompts on a rejected code

## Options

| opt | default | meaning |
|---|---|---|
| `--method` | `push` | `push` (number) or `code` (verification code) |
| `--mode` | `auto` | `tui` in a real terminal, `text` when no TTY |
| `--vault` | profile `azure_vault_service` | vault entry with the password |
| `--pw-file` | - | 0600 password file (fallback when no vault) |
| `--new-pw-file` | - | new password (0600) for a forced first-sign-in or expired change |
| `--chrome` | `AZLOGIN_CHROME`, else `google-chrome` on PATH, else `/opt/google/chrome/chrome` | Chrome binary playwright drives |
| `--number-file` / `--code-file` / `--status-file` | `/tmp/azlogin-*` | text-mode relay and status files |

Password source order (never on argv): vault → `--pw-file` → `$AZLOGIN_PASSWORD`. New-password order: `--new-pw-file` → `$AZLOGIN_NEW_PASSWORD`.

## Profile keys

- `azure_tenant_id`, `azure_app_id_uri` - the Azure enterprise app for AWS SAML, shared by the organisation's SAML profiles
- `azure_default_username`
- `azure_vault_service` - local key: vault entry with the password; ignored by the AWS CLI and aws-azure-login
- `azure_default_role_arn` - picks account and role from the assertion; omit when only one role is assigned, `parse_role` then takes it
- `region`
- assume-role asks for the maximum session duration the role allows: 12 hours (43200 s) first, stepping down whole hours to the longest accepted duration; no duration config; legacy `azure_default_duration_hours` and `azure_default_remember_me` keys are ignored and dropped on bridge save

All non-secret; the password lives in the vault only.

## Setup

1. Real Chrome at `/opt/google/chrome/chrome` (or set `AZLOGIN_CHROME`, or install `google-chrome` on PATH); `azlogin` reuses system Chrome, no browser download
2. the `azlogin` console script from the extension (`jupyterlab_vault_extension.auth.cli:azlogin_main`), installed with the extension's optional `azlogin` extra (`playwright`, `textual>=0.80`, `rich>=13`); the module in `jupyterlab_vault_extension/auth/azlogin.py` also runs with a Python that already has playwright (plus textual for `--mode tui`)
3. Profile keys in `~/.aws/config`; password in the vault entry `azure_vault_service` names

## Troubleshooting

- **Passkey screen** (FIDO, Windows Hello, security key) - headless Chrome cannot use the passkey of the user's machine. Use the AWS bridge view of the Authentication tab
- **"Update your password"** (first sign-in or expired) - 3 password fields. Change it in a browser, or pass `--new-pw-file <0600>` and the handler fills current, new, confirm. Then update the vault entry
- **Stall after MFA** - a screen azlogin cannot drive. Read `/tmp/azlogin-net.log` (URL flow `login → SAS/ProcessAuth → ... → signin.aws.amazon.com/saml`) and `/tmp/azlogin-stuck.png`. The stall detector logs the screen text after ~10 s frozen
- **`role X not assigned`** - the assertion lacks that role; `parse_role` lists the available ones. Fix `azure_default_role_arn` or omit it
- **Push not delivered** - Azure risk throttle after a wrong number or rapid retries. Wait 45-60 s, retry, or use `--method code`
- **Wrong account after login** - credentials match `azure_default_role_arn` at login time. Change the ARN, log in again
- **Bot wall, no username field** - handled: clean user agent, `navigator.webdriver` hidden, `--disable-blink-features=AutomationControlled`
- **`Failed to launch chromium ... executable doesn't exist at /opt/google/chrome/chrome`** - Chrome is missing. Install Chrome or point `AZLOGIN_CHROME` at it
- **Missing packages** - `azlogin.py is missing required packages:` lists each missing package and prints the pip install command, exit 1; the extension's optional `azlogin` extra installs all of them

## Files

- `/tmp/azlogin-net.log`, `/tmp/azlogin-stuck.png`, `/tmp/azlogin-status.json` - diagnostics and text-mode status
- vault entries `aws-session/<profile>` and `aws-session-token/<profile>` (vault category: [bridge.md](bridge.md#vault-entries-and-session-layout))
- `~/.cache/aws-authentication/aws-login-bridge-state.json` (or `~/.aws/aws-login-bridge-state.json` while legacy paths are active) - bridge state entry for the profile recorded after a successful sign-in (role, expires, issued, expires_estimated false, vault_synced true)
