# Azure SAML profiles

Azure AD SAML federation to an IAM role. `saml-passkey` signs in through the AWS bridge view of the `Authentication tab` with a passkey on the user's machine and the `AWS SAML to lab` bookmarklet; `saml-azlogin` runs `azlogin <profile>` in headless Chrome with password plus phone MFA. Both write the same two vault entries and record the session role, expiry, issued time and `vault_synced: true` in bridge state, so every SAML profile reads the session and shows its status the same way afterwards. All routes named here live under `<base>/jupyterlab-vault-extension/auth/`. Page and route mechanics: [bridge.md](bridge.md); `azlogin` options and flow: [azlogin.md](azlogin.md).

## Which path

- password plus phone MFA → `azlogin <profile>` ([azlogin.md](azlogin.md))
- passkey-only account (FIDO, Windows Hello, security key) → AWS bridge view of the Authentication tab with method `saml-passkey`; the passkey stays in the user's browser or OS, so a headless browser on the server cannot sign in and `azlogin` stalls on the passkey screen
- no iframe is possible: `login.microsoftonline.com` and `signin.aws.amazon.com` send `X-Frame-Options: DENY`, so the AWS bridge uses a page plus a bookmarklet

## Profile keys

```ini
[profile acme-prod-saml]
azure_tenant_id = 11111111-2222-3333-4444-555555555555
azure_app_id_uri = aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
azure_default_username = user@example.com
azure_vault_service = azure/example
azure_default_role_arn = arn:aws:iam::100000000003:role/AdministratorAccess
region = eu-west-1
credential_process = /path/to/session-helper acme-prod-saml
```

- `azure_tenant_id`, `azure_app_id_uri`: the Azure enterprise app for AWS SAML, shared by the organisation's SAML profiles
- `azure_default_username`: federated user's Azure account
- `azure_vault_service`: vault entry holding the Azure password, read by `azlogin` only (ignored by AWS CLI and aws-azure-login)
- `azure_default_role_arn`: picks account and role from the assertion; CLI `configure` requires it, and omission is supported only in a hand-written config section when one role is assigned (then `parse_role` takes it)
- `region`: AWS region of the account
- Azure SAML sign-in asks for the maximum session duration the role allows: 12 hours (43200 s) first, stepping down whole hours to the longest accepted duration; no duration config key
- legacy `azure_default_duration_hours` and `azure_default_remember_me` keys are ignored and dropped when the profile section is written
- all non-secret; the password lives in the vault only
- CLI equivalent (resolves helper path and creates files on a fresh HOME):

```bash
jupyterlab-vault auth configure --profile acme-prod-saml --method saml-passkey --region eu-west-1 --group Acme \
  --azure-tenant-id 11111111-2222-3333-4444-555555555555 \
  --azure-app-id-uri aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee \
  --azure-default-username user@example.com --azure-vault-service azure/example \
  --azure-default-role-arn arn:aws:iam::100000000003:role/AdministratorAccess
```

- for `saml-azlogin` the same fields are required; `saml-passkey` does not require `azure_default_username` or `azure_vault_service`

## AWS bridge sign-in flow (saml-passkey)

1. Open the Authentication tab (vault panel authentication button, or palette `Open AWS bridge`) and select the profile, or run `jupyterlab-vault auth sign-in <profile>`; click Sign in. Azure opens in a new tab, not a popup (a popup window has no bookmarks bar)
2. Passkey on the user's machine → AWS page `Select a role`
3. Click the bookmarklet `AWS SAML to lab` (drag it once from the AWS bridge view to the bookmarks bar, or click Copy beside it and paste it as the URL of a new bookmark). It sends `SAMLResponse` to the AWS bridge view with `window.opener.postMessage` and closes the tab
4. The AWS bridge view shows Signed in with the end time

- fallback: no `window.opener` (Azure sends `Cross-Origin-Opener-Policy-Report-Only: same-origin`; enforcing it would remove the opener) → the bookmarklet copies the response → user pastes it under `Paste the response instead`
- the view Sign in opens the saved Setup link, or asks the auth route `GET /jupyterlab-vault-extension/auth/start?profile=<p>` for a fresh Azure SAML sign-in URL built with `SAMLRequest`; `POST /jupyterlab-vault-extension/auth/saml` `{profile, saml}` calls `parse_role` then `sts assume-role-with-saml`, writes `aws-session/<p>` and `aws-session-token/<p>` (vault category: [bridge.md](bridge.md#vault-entries-and-session-layout)) and state role/expiry/`vault_synced: true`; with `cache_token` on it also caches the STS session credentials in auth server memory and the cache file
- signing states: row and master view show Signing in with the current step (`Waiting for the bookmark on the AWS page Select a role`, then `Assuming the role` or `Checking the credentials` after submit); completion or failure clears it; both portal and SAML waiting states end after `SIGNIN_ABANDON_MS` = 60000 ms, and a later answer is still accepted; bookmark messages accepted only from `https://<name>.awsapps.com` and `https://<name>.portal.<region>.app.aws`
- a Jupyter server restart or another sign-in does not persist a pending SAML wait; the AWS bridge view polls the profiles route every 30 s
- `azlogin` sets no signing-progress state; after its vault write it records the completed session in bridge state (see below)

## Session, vault and credential read path

- SAML sign-in writes `aws-session/<profile>` (username access key id, password secret access key, notes `{"expires": "<ISO>"}`) and `aws-session-token/<profile>` (password session token, notes expiry), in the profile's vault category; token never in notes so `vault list --json` returns no session secret
- lifetime is the longest whole-hour duration from 1 to 12 hours the role allows (12 h first, stepping down on `DurationSeconds` or `MaxSessionDuration` refusals); after expiry the helper refuses with `session expired` until next sign-in
- each profile carries `credential_process = <resolved session helper> <profile>`; resolved order: env override, existing `~/.aws` helper, bundled `scripts/aws-session-credential-vault` ([onboarding.md](onboarding.md)); at startup a stale installed `~/.aws/aws-session-credential-vault` with the helper signature is refreshed from the bundled script mode 0700, and when replacement fails the stale copy is skipped for the bundled script; custom helpers without the signature keep precedence
- helper makes one `vault exec` with four `--env` reads (`AK`, `SK`, `TOKEN`, `NOTES`) and prints five-key credential-process JSON (`Version`, `AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`); failures go to stderr only with stdout empty; keyring cache in `@u` until 300 s before Expiration
- locked vault raises unlock notification (`aws · <profile>`, or `aws-authentication · <profile>` for `azlogin` password reads) and an `aws` call waits for the click; unlock in foreground before detached `azlogin`
- Token cache switch applies to SAML profiles too: on, the auth server caches STS session credentials in memory and in the selected cache file (`~/.cache/aws-authentication/cache.json`, or `~/.local/state/aws-login-bridge/cache.json` while legacy paths are active) from the next SAML login or unlocked vault fill, restored at startup; a profile whose state `expires` is at or before now (UTC, naive treated as UTC, `expires_estimated` counts) is expired: every read drops its cached credentials and cache file entry and reports `token_cached` and `vault_synced` false; cached SAML credentials are also stale and dropped on every read and startup restore when their `Expiration` is at or before now or earlier than the profile state expires (ACC-RENEW-96-SAML-CACHE), while missing or unparseable `Expiration` stays non-stale in memory (startup restore drops entries without a parseable `Expiration`); off/remove/rename/terminal failure clears; SAML cannot auto-renew (no auto-renew control, row icon or dashboard count; stored `auto_renew` ignored; config save stores false)
- `azlogin` and the AWS bridge write identical entries and record `role`, `expires`, `issued` and `vault_synced: true` in bridge state (`azlogin` also records `expires_estimated: false`), so sessions read and show status identically; `GET /profiles` and CLI `profiles --json` return timezone-naive stored `expires` and `issued` as UTC offset-aware ISO (`+00:00`); `Z` or explicit-offset values and the state file stay unchanged; missing or unparseable stored `expires` and unparseable stored `issued` stay as stored; when `issued` is missing but `expires` exists, `profiles()` derives `issued` from `expires` minus one hour, also offset-aware ISO (naive `expires` read as UTC); check with `aws sts get-caller-identity --profile <p>`; `aws configure list --profile <p>` reports access key type `custom-process`
- `azlogin` resolves the session helper in the same order as the auth server (env `AWS_LOGIN_BRIDGE_HELPER`, existing `~/.aws/aws-session-credential-vault`, bundled `scripts/aws-session-credential-vault`) and calls its `note_state` for the profile, overwriting a stale prior expiry; while legacy data exists and no new state exists, the helper reads and writes legacy `~/.aws/aws-login-bridge-state.json` in place (no migration), otherwise `~/.cache/aws-authentication/aws-login-bridge-state.json`; the auth routes refresh a stale installed session helper at startup, or copy `scripts/aws-session-credential-vault` over the installed `~/.aws` copy so `azlogin` loads the updated helper; migration runs only on the explicit `jupyterlab-vault auth migrate` command; a state write failure prints one terse line `azlogin: bridge state not updated (<type>)` to stderr and still completes the sign-in

## Credentials file cleanup

A `[profile]` section in `~/.aws/credentials` outranks `credential_process` and must be removed for the vault to be the only source. This removal is the one allowed edit to that file: drop the profile's sections, keep other entries, leave mode 0600. `aws configure list --profile <profile>` reports `custom-process` once clean. A generic removal for named profiles:

```bash
python3 - <profile> [<profile> ...] <<'EOF'
import configparser, pathlib, sys
p = pathlib.Path.home() / ".aws" / "credentials"
c = configparser.RawConfigParser()
c.read(p)
for s in list(c.sections()):
    name = s[8:] if s.startswith("profile ") else s
    if name in sys.argv[1:] or s in sys.argv[1:]:
        c.remove_section(s)
with p.open("w") as f:
    c.write(f)
p.chmod(0o600)
EOF
```

## Hard rules and troubleshooting

- never ask for the `SAMLResponse` in chat: it is a bearer credential until it expires
- never write a credential to `~/.aws/credentials`; remove any same-named section; the SAML flow writes only the two vault entries
- report the role name, never the full assumed-role ARN (its session name is the user's e-mail)
- expired session: sign in again in the AWS bridge view of the Authentication tab or with `azlogin <profile>`, then check with `get-caller-identity`
- passkey screen (FIDO, Windows Hello, security key): headless Chrome cannot use the user's passkey; use the AWS bridge view in the Authentication tab
- browser password prompt or wrong account: credentials match `azure_default_role_arn` at login time; fix the ARN and sign in again
- `role X not assigned`: assertion lacks that role; `parse_role` lists available roles; fix or omit `azure_default_role_arn`
- malformed SAML: `POST /jupyterlab-vault-extension/auth/saml` returns 400 `{error}` and writes no config or state; errors are one-line and redact SAML input
- browser open failure on Sign in: the AWS bridge view, while it still shows that profile, shows `#error` and `Open sign-in page` link; copy the URL and open it manually
