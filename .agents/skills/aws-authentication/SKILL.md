---
name: aws-authentication
description: Signs in to AWS, generic OAuth and generic SAML from the lab. AWS uses the AWS Authentication Bridge, a JupyterLab page and CLI - Azure SAML passkey, IAM Identity Center access portal tokens with auto-renew, static passkey-vault keys, and azlogin password plus phone MFA. Use when aws fails with ExpiredToken, "has no valid session" or missing credentials; when adding, configuring, renaming, removing or renewing an AWS profile; opening the AWS login page; using "AWS portal to lab" or "AWS SAML to lab"; reading or copying cached credentials; checking the access portal token or session; handling "the access portal session ended", a SAMLResponse, assume-role-with-saml, auto-renew, an Azure passkey screen, the token cache; or running azlogin. The OAuth and SAML relay brings the answer of a sign-in from the browser into the lab without AWS - use for codex login, claude login, an OAuth localhost callback that cannot connect, or a SAMLResponse for another site.
---

# AWS, OAuth and SAML sign-in

The authentication bridge is the extension's one Authentication tab in JupyterLab, holding the AWS Authentication Bridge, the Generic SAML bridge and the Generic OAuth bridge. Open it from the vault panel authentication button (shield with checkmark, title `Open authentication`) or the command palette `Authentication` commands `Open authentication`, `Open AWS bridge`, `Open SAML bridge` and `Open OAuth bridge`. It runs inside the JupyterLab server: the auth routes under `<base>/jupyterlab-vault-extension/auth/` and the 60 s renewal loop; no standalone bridge server and no manual bridge start. After 10 minutes without use while the Authentication tab is not open, the bridge turns off: the renewal loop stops and active relay sign-ins are cleared; opening the tab or any auth route call turns it back on.

Three separate sign-ins: AWS through the AWS Authentication Bridge, generic OAuth and generic SAML through the relay views. All three run inside JupyterLab as the Authentication tab, through the `jupyterlab-vault auth` CLI and the extension auth routes.

| Sign-in | Use it when | Command | Details |
|---|---|---|---|
| AWS | an AWS profile needs credentials, also through Azure SAML | `jupyterlab-vault auth sign-in <profile>` or `azlogin <profile>` | [AWS methods](#aws-methods) |
| OAuth | a program in the lab waits on a localhost address | `jupyterlab-vault auth relay run -- <tool>` | [OAuth sign-in](#oauth-sign-in) |
| SAML | you need the SAMLResponse of another site | `jupyterlab-vault auth relay saml '<address>'` | [SAML sign-in](#saml-sign-in) |

`jupyterlab-vault auth` is the primary CLI. The page is at `<base>/jupyterlab-vault-extension/auth/page?view=chooser|aws|saml|oauth`. The older names `aws-login-bridge` and `auth-relay` remain compatibility entry points to the same routes; `aws-login-bridge serve` and a bare `aws-login-bridge` report that the bridge server is gone.

## Authentication tab

- the four palette command ids are `passkey:auth-open`, `passkey:auth-aws`, `passkey:auth-saml` and `passkey:auth-oauth`
- the chooser shows `Choose a bridge` above three cards: AWS Authentication Bridge, Generic SAML bridge and Generic OAuth bridge; each card's Open action shows its view in the same tab
- every bridge view has a sidebar with AWS bridge, Generic SAML bridge and Generic OAuth bridge and a `CONFIG` footer button; AWS profile groups appear under AWS bridge only; the account list scrolls on its own when profiles exceed the viewport height while the bridge rows and `CONFIG` footer stay visible
- the page URL is `<base>/jupyterlab-vault-extension/auth/page?view=<view>` with views `chooser`, `aws`, `saml`, `oauth`; `?profile=<p>` selects an AWS profile, `#config` opens AWS configuration

## Relay views for OAuth and SAML

No accounts, nothing to set up. The Generic SAML bridge and Generic OAuth bridge views replace the standalone relay page. Details and limits: [references/auth-relay.md](references/auth-relay.md).

- open the matching view with `Open OAuth bridge` or `Open SAML bridge`; `jupyterlab-vault auth relay` prints the page address `<base>/jupyterlab-vault-extension/auth/page?view=saml|oauth` on stderr
- the user drags the bookmarklet `Sign-in to lab` from the view to the bookmarks bar once
- without the bookmarklet, paste the answer under `2. Paste the answer` and click `Deliver`
- the view shows `✓ Delivered` when the answer arrived and was not refused
- `jupyterlab-vault auth relay` calls the `/jupyterlab-vault-extension/auth/relay-*` routes; `saml` and `oauth` exit 1 after 10 minutes without an answer; `relay run -- <tool>` returns the tool's exit code, and `relay run` with no command stays open until Ctrl-C (130)
- the stdout of `saml` and `oauth` is a bearer secret: never put it into chat or a log

## OAuth sign-in

```bash
jupyterlab-vault auth relay run -- codex login  # or: run -- claude auth login
jupyterlab-vault auth relay run
jupyterlab-vault auth relay oauth '<address>'
```

- `run -- <tool>` starts the tool, which fills in its address if it uses `BROWSER`; else the user pastes it from the terminal
- `run` without a tool serves any program in the lab until Ctrl-C; the user pastes the address that the program printed
- the user clicks `Sign in` in the Generic OAuth bridge view, signs in, then clicks the bookmarklet on the page "This site can't be reached"; the answer is the address of that page
- `run` delivers the answer to the waiting program; `oauth` prints it and needs a `redirect_uri` in `<address>`
- limit: `run` delivers only to an `http` localhost `redirect_uri`; otherwise the code goes into the terminal by hand

## SAML sign-in

```bash
jupyterlab-vault auth relay saml '<address>' [--json]
```

- the user clicks `Sign in` in the Generic SAML bridge view, signs in, then clicks the bookmarklet on the page with the SAML response; the answer is the SAMLResponse
- stdout gets it in base64, signature not checked; `--json` prints JSON with `RelayState`
- limit: a site that uses the response at once shows no page to capture it from
- for AWS use `saml-passkey` or `saml-azlogin` in [AWS methods](#aws-methods)

## AWS onboarding

AWS logins for any user and host, on demand. Profiles live in `~/.aws/config`; profile keys select the login method. The AWS Authentication Bridge is the AWS bridge view of the Authentication tab (`.../auth/page?view=aws`), the extension auth routes and the `jupyterlab-vault auth` CLI. It signs in through Azure SAML or the IAM Identity Center access portal, keeps role credentials in the passkey vault, renews them, and exposes every action as a CLI command. Static vault keys and `azlogin` cover the other two paths.

Self-service from a fresh HOME through CLI or page; no manual file edits. State, cache and logs default under `~/.cache/aws-authentication/`. Full setup: [references/onboarding.md](references/onboarding.md).

- requirements: Python >= 3.12; the `jupyterlab_vault_extension` package with its Authentication tab and auth routes; `jupyterlab-vault` CLI and Python package; optional `keyctl`; `playwright`, `textual>=0.80`, `rich>=13` and Chrome for `azlogin` (optional `azlogin` extra)
- bundled portable executable helpers under `scripts/`: `aws-session-credential-vault` (python) and `aws-credential-vault` (bash); tools resolve from env overrides then PATH (`AWS_LOGIN_BRIDGE_KEYCTL`, `AWS_LOGIN_BRIDGE_VAULT_CLI`, `AWS_LOGIN_BRIDGE_PYTHON`, `PYTHON`)
- resolution: `AWS_LOGIN_BRIDGE_HELPER` / `AWS_LOGIN_BRIDGE_SESSION_CP` / `AWS_LOGIN_BRIDGE_VAULT_CP` override, else existing `~/.aws/<helper>`, else bundled `scripts/<helper>`; configure writes the resolved `credential_process`; at startup the extension replaces a stale installed `~/.aws/aws-session-credential-vault` with the helper signature from the bundled script (mode 0700), a failed replace falls back to the bundled script, custom helpers stay untouched; copy `scripts/aws-session-credential-vault` over the installed copy to refresh it without a restart; while unmigrated, new processes share the legacy paths in place with a running process and need no stop or restart merely to read or write legacy data; migration runs only on the explicit `jupyterlab-vault auth migrate` command
- fresh HOME: CLI `configure` or AWS bridge `Add configuration` creates `~/.aws` 0700 and config 0600, with state under `~/.cache/aws-authentication` 0700/0600; the auth routes start empty (`GET /jupyterlab-vault-extension/auth/profiles`, `.../config-candidates`) and create `~/.aws` only on first write
- no manual start: the auth routes mount with the extension in the running JupyterLab server; open `Open authentication` from the vault panel authentication button or run `jupyterlab-vault auth`
- `logs`, `usage` and `migrate` read or write local files directly; `token` reads the secret cached in the Jupyter server process; every other command calls its auth route
- missing config/state, helper env path, `keyctl`, `jupyterlab-vault`, locked vault, browser open failure or unreadable vault entries degrade with terse errors or fallback

### AWS methods

| Method | Profile keys | Sign-in | Reference |
|---|---|---|---|
| `portal-token` | `portal_account_id`, `portal_role_name`, optional `portal_start_url`, `region` | AWS bridge Sign in, `AWS portal to lab` bookmarklet on access portal | [references/access-portal.md](references/access-portal.md) |
| `saml-passkey` | `azure_tenant_id`, `azure_app_id_uri`, `azure_default_username`, `azure_vault_service`, `azure_default_role_arn`, `region` | AWS bridge Sign in, passkey, `AWS SAML to lab` bookmarklet or paste | [references/azure-saml.md](references/azure-saml.md) |
| `saml-azlogin` | same SAML keys, password plus phone MFA | `azlogin <profile>` outside the extension | [references/azure-saml.md](references/azure-saml.md), [references/azlogin.md](references/azlogin.md) |
| `static-vault` | `vault_service` (defaults profile name), optional `region` | none; vault entry `aws/<vault_service>` | [references/static-vault.md](references/static-vault.md) |

- `configure --profile P --method M` requires `--group` and accepts every method field, `--region`, `--setup-link`, `--auto-renew`/`--no-auto-renew`, `--cache on|off`, `--vault-category`; AWS bridge `Add configuration` offers the same methods
- Azure SAML: passkey-only uses the AWS bridge (headless Chrome cannot use the user's passkey); password plus MFA uses `azlogin`; `login.microsoftonline.com` and `signin.aws.amazon.com` send `X-Frame-Options: DENY`, so the bridge uses a page and bookmarklet, no iframe
- Azure SAML sign-in asks for the maximum session duration the role allows: 12 hours (43200 s) first, stepping down whole hours to the longest accepted duration; no duration config; legacy `azure_default_duration_hours` and `azure_default_remember_me` keys are ignored and dropped when the profile section is written
- access portal bookmarklet reads the bearer token from cookie `x-amz-sso_authn` or the portal's own requests, with `Access keys` dialog fallback; Access keys duration is set in AWS by permission set session duration and they do not renew; static keys have no sign-in or auto-renew and print credential JSON via `vault exec`
- host `/aws-authentication <account> login` opens the Authentication tab at the AWS bridge view with `?view=aws&profile=<p>`; else `jupyterlab-vault auth sign-in <profile>` or the page URL

## AWS bridge view and credentials

Full page, route, state and CLI contracts: [references/bridge.md](references/bridge.md). Every route lives under `<base>/jupyterlab-vault-extension/auth/`.

- AWS bridge view at `<base>/jupyterlab-vault-extension/auth/page?view=aws`; runs on the JupyterLab origin so it takes the lab theme, light and dark; header/tab icon `favicon` route with the AWS cube
- a group is mandatory: a profile without a stored `group` is UNCONFIGURED, listed only in Configuration, and absent from the sidebar and the dashboard, which shows only the number of such profiles; its group is never guessed; set it with Save in Configuration or `set P --group G`, not with `configure`
- sidebar groups profiles by stored `group` (key lowercased, label keeps first profile's case); default colour `--jp-brand-color1`; header menu offers Red (`rose`), Orange (`peach`), Yellow (`lemon`), Green (`mint`), Blue (`sky`), Purple (`lavender`), Default; the `group-colour` route stores overrides in reserved `__group_colours__`, surviving reload/restart
- master view: account, role, region, best method/fallback; Sign in opens URL in new tab (never the `renew` route); blocked popup shows `#error` and `Open sign-in page`; Renewal row has lowercase link-styled `renew now` while auto-renew active with token; during renewal or `unlock` it shows `Renewing...` and main Credentials bar animates a 40% brand segment left-right by CSS keyframes even under `prefers-reduced-motion`
- dashboard with no selection: profile counts, Needs attention, Upcoming, Groups; with zero profiles `#dash-empty` shows `No profiles yet` and `Open CONFIG in the footer to add a profile.` instead of `All profiles with a group are signed in.` or the select-an-account hint; with profiles but no group it shows `No configured profiles` and `Open CONFIG in the footer and set a group.`; when some profiles have a group and others have none, Needs attention ends with one line, `1 profile without a group - set it in CONFIG.` or `<n> profiles without a group - set it in CONFIG.`
- merged Token row: Token cache switch aligned with Auto-renew switch; state `Off · nothing kept in bridge memory`, `On · cached and kept across bridge restarts` or `On · cached at the next sign-in or vault unlock`; token icons cached then vault or `not stored` (an expired profile shows no icons, `not stored`, and no `copy secrets`); with `cache_token`, lowercase link `copy secrets` copies cached secret with transient lowercase `copied` cue; cached-token chip in sidebar and Token row fetches the `token` route on click/Enter/Space and shows `copied` near icon (`Copy failed` fallback)
- Auto-renew row (stored refresh token approval): switch, state text (`Not started - approve Auto-renew to keep renewing after the portal session ends` for an auto-renew-on portal profile with no stored token or session, switch unchecked); approval strip shows `On the AWS page, confirm this code matches the one given to you:`, countdown, monospace code, Copy, `open approval page`, Cancel; polls the `portal-device` route every 2 s; no prompt/confirm/alert
- Configuration (`CONFIG` footer button): accordion per profile, those without a group first, with `READY` (a group and either a saved setup link or method `saml-azlogin` or `static-vault`; `saml-passkey` and `portal-token` need the saved setup link)/`UNCONFIGURED`/`DIRTY`, method/setup-link/auto-renew fields, Group/Vault category/Region comboboxes (no native select/datalist), 4-second armed Remove, Save, inline Rename, Add configuration; `Add configuration` opens a modal dialog titled `Add configuration` with a lowercase `help` link beside only the difficult method-specific fields (visible text `help`, title and accessible name `help: where to get <field>`): `azure-tenant`, `azure-app`, `azure-vault` and `azure-role` for Azure SAML, `portal-account`, `portal-role` and `portal-start` for access portal, `static-service` for static key; common fields, Azure username and Region show none; a link opens the `Where to get the values` dialog at that field's where-to-get entry, with entries for all fields under Common fields, Azure SAML fields, Access portal fields and Static key fields (Authentication method names all four choices), field origins and anonymised examples, and Close, Escape or backdrop click hides only the help dialog and returns focus to the link with typed values intact; Cancel, Escape and backdrop click close the modal without a request and restore focus to Add configuration, a successful Add also returns focus to Add configuration, errors show inside the modal; dirty shading; `refreshCombos()` on changes
- cached credentials: temporary secrets persist in `~/.cache/aws-authentication/cache.json` (or `~/.local/state/aws-login-bridge/cache.json` while legacy paths are active; see data location; dir 0700, file 0600, atomic; override `AWS_LOGIN_BRIDGE_CACHE_FILE`), restored at startup before the auth routes and renewal loop; portal token with `sso_region` and SAML STS credentials persist; static vault keys stay memory-only; refresh bundle never cached; `GET /jupyterlab-vault-extension/auth/token?profile=<p>` requires `X-AWS-Bridge-Token: 1`; CLI `token P` prints raw portal token or compact credentials JSON; a profile whose state `expires` is at or before now (UTC, naive treated as UTC, `expires_estimated` counts) is expired: every read drops its cached secrets in auth server memory and the cache file (including portal tokens) and reports `token_cached` and `vault_synced` false, and the `token` route/CLI fail with the no-cached-secret error; cached SAML credentials are stale and dropped on every read and startup restore when their `Expiration` is at or before now or earlier than the profile state expires (ACC-RENEW-96-SAML-CACHE), and missing or unparseable `Expiration` stays non-stale in memory (startup restore drops entries without a parseable `Expiration`)
- vault entries `aws-session/<p>`, `aws-session-token/<p>`, `aws-sso-token/<p>`, `aws-sso-refresh/<p>`, static `aws/<vault_service>`; category per profile: Vault category in Configuration or `set P --vault-category C`, empty clears it, a saved change moves the existing entries (after the next unlock when the vault is locked); with none chosen new entries get `infrastructure`; no token, refresh token, client secret or device code in state, logs or argv ([references/bridge.md](references/bridge.md#vault-entries-and-session-layout))
- naive timestamps: `profiles` route and CLI `profiles --json` return timezone-naive stored `expires` and `issued` as UTC offset-aware ISO (`+00:00`); `Z` or explicit-offset values and the state file stay unchanged; missing or unparseable stored `expires` and unparseable stored `issued` stay as stored; when `issued` is missing but `expires` exists, `profiles()` derives `issued` from `expires` minus one hour, also offset-aware ISO (naive `expires` read as UTC); page status, bars and dates use the same UTC reading
- locked vault raises unlock notification (`aws · <profile>` for helpers, `aws-authentication · <profile>` for `azlogin`) and the `aws` call waits; unlock in foreground before detached `azlogin`
- state `~/.cache/aws-authentication/aws-login-bridge-state.json` (or `~/.aws/aws-login-bridge-state.json` while legacy paths are active; 0600) holds role, expiry, issued, start URL, token/refresh flags, `refresh_delete_pending`, `cache_token`, `vault_synced`, `auto_renew` (false on disable and terminal renewal failure, true on approval), method, setup link, `group`, `vault_category`, `vault_category_pending`, `excluded`, `added`, reserved `__group_colours__`; lock `~/.cache/aws-authentication/aws-login-bridge-state.lock` (or `~/.aws/aws-login-bridge-state.lock` while legacy paths are active; 0600); pending device login memory-only
- data location: state, lock, cache and logs default under `~/.cache/aws-authentication/` (override `AWS_LOGIN_BRIDGE_DATA_DIR`); while legacy regular data exists (`~/.aws/aws-login-bridge-state.json` or `.lock`, or any regular file under `~/.local/state/aws-login-bridge/`, including any existing `bridge-legacy.log`; `/tmp/aws-login-bridge.log` is not read or copied) and `~/.cache/aws-authentication/aws-login-bridge-state.json` does not exist and `AWS_LOGIN_BRIDGE_DATA_DIR` is unset, auth routes and session helper use the legacy paths in place (`~/.aws` state and lock, `~/.local/state/aws-login-bridge` cache and log unless `AWS_LOGIN_BRIDGE_LOG_DIR`/`AWS_LOGIN_BRIDGE_CACHE_FILE` override) and never move files, so a running Jupyter server and new processes share the same state, lock, cache and log; an existing new state file wins over legacy data; a fresh HOME uses the `~/.cache` paths; migration runs only on the explicit `jupyterlab-vault auth migrate` command: regular legacy files move with bytes kept and each moved file set to mode 0600 (data dir 0700, EXDEV fallback), destination conflicts leave the legacy file in place with a secret-free warning, `AWS_LOGIN_BRIDGE_LOG_DIR` skips log files and `AWS_LOGIN_BRIDGE_CACHE_FILE` skips `cache.json`, while `AWS_LOGIN_BRIDGE_DATA_DIR` skips all migration so an override never touches paths under HOME
- bridge log `~/.cache/aws-authentication/bridge.log`, or `~/.local/state/aws-login-bridge/bridge.log` while legacy paths are active (data dir override `AWS_LOGIN_BRIDGE_DATA_DIR`, log dir override `AWS_LOGIN_BRIDGE_LOG_DIR`, dir 0700 file 0600) rotates daily at UTC midnight keeping five dated backups `bridge.log.YYYY-MM-DD` plus the current `bridge.log` (up to six dates of retained lines); UTC ISO-8601 lines cover request lines without query, renewal results, locked-vault events and redacted route errors; never bodies, tokens, secrets, device/user codes or approval URLs
- page reads the `profiles` route every 30 s; POSTs send `X-XSRFToken`; auth POST routes require `application/json`, else 403

## AWS auto-renew and refresh

Details: [references/access-portal.md](references/access-portal.md), [references/bridge.md](references/bridge.md#renewal-caching-and-refresh-flow).

- only portal profiles on method `portal-token` are eligible; `auto_renew` defaults true with a stored portal token, false otherwise; SAML, static and other portal methods store and report false; turning auto-renew off from the Session #lasting switch, Configuration Auto-renew switch, CLI `auto-renew off` or `set --auto-renew off`, or a method change off `portal-token` stores `auto_renew: false`, clears `refresh_token` and queues deletion of `aws-sso-refresh/<p>`; it stays false across later bookmarklet sign-ins until explicitly switched on and approved again; a terminal renewal failure clears `token`, `refresh_token` and `auto_renew`
- states: `on` (setting on, token stored), `off`, `not started` (setting on, no token and no recorded session), `broken` (setting on, no token after a session existed); renewal skips not started and broken; Auto-renew on counts on only, Auto-renew Err broken only
- every 60 s the renewal loop renews credentials ending within 17 minutes (`AHEAD` = helper `RENEW` 600 s + `UNLOCK_WAIT` 300 s + 120 s); renewal ends 12 minutes before credentials do, before the helper's 10 minutes, so an aws call is served from cache
- vault unlocked: token from `aws-sso-token/<p>`, rotate token and `aws-sso-refresh/<p>` in one vault write on HTTP 401; vault locked: one unlock request per period (`jupyterlab-vault vault unlock --timeout 300`); still locked after 5 minutes uses only cached portal token when Token cache is on, with no vault writes and no rotation
- auto-renew: one-time device approval (`POST .../auth/portal-device`, `GET .../auth/portal-device`, `auto-renew enable P`) stores `aws-sso-refresh/<p>` with `refresh_token: true` and `auto_renew: true`, renewing after the browser session ends until AWS refuses or expires it; disable sets `refresh_token: false`, `refresh_delete_pending: true` and `auto_renew: false`, deletes `aws-sso-refresh/<p>` when vault unlocked, retries on unlock; Configuration Auto-renew off, CLI off and a method change off `portal-token` reach the same transition; auth server and helper refresh guards treat `refresh_token: false`, `refresh_delete_pending: true` or `auto_renew: false` as no bundle; terminal OAuth errors and HTTP 401 renewal failures mark `token`, `refresh_token` and `auto_renew` false; transient errors leave token state unchanged
- `auto-renew status [P]`, `on|off P`, `now [P]`, `enable P`, `disable P`; `auto-renew now` with no profile renews every eligible auto-renew-on token-holding profile sequentially, prints `renewed <profile> until <expires>`, exits 1 if any failed; with `P` renews that portal profile regardless of setting
- without auto-renew or refresh, HTTP 401 marks `token: false`, `refresh_token: false` and `auto_renew: false` and the helper exits naming the AWS login bridge page; sign in again, then switch Auto-renew on and approve the code
- limits: one approval per profile; pending device login memory-only; refresh token and OIDC client lifetime (about 90 days in probing) set by AWS; enabling needs https portal start URL and recorded `sso_region`

## AWS CLI

Full flags, fallbacks and outputs: [references/bridge.md](references/bridge.md#command-line). All commands are below `jupyterlab-vault auth`.

| Command | Purpose |
|---|---|
| `profiles [--json]`, `candidates [--json]` | list bridge profiles or candidates; `--json` matches routes |
| `configure --profile P --method M --group G ...` | add a profile that is not active in the bridge and write config/state; `set` updates an active one |
| `set P ...`, `cache P on\|off`, `remove P`, `rename P NEW` | update fields, toggle Token cache, remove, rename |
| `sign-in P`, `saml P`, `portal P [--from FILE\|-]` | open/print sign-in URL or submit payloads |
| `renew P`, `auto-renew status\|on\|off\|now\|enable\|disable ...` | renew and manage auto-renew |
| `token P [--json]`, `logs [--lines N] [--path]` | cached secret; selected bridge log (`~/.cache/aws-authentication/bridge.log` by default; legacy path while legacy paths are active) |
| `usage [--json]` | print the local usage counters of the last 30 days |
| `migrate` | move legacy bridge state, cache and logs into the data directory |

- exit codes: 0 success, 1 validation/action failure (one-line stderr error; refused input writes no config or state), 2 usage; `logs` reads daily rotations oldest to newest and exits 0 with a path message when no log exists
- output hygiene: only `token` prints a secret on stdout (and `--json` data); `auto-renew enable` prints `Approval code: <user_code>`; no command logs tokens, keys, session tokens, SAMLResponse, refresh tokens, client secrets, device codes, verification URLs or approval URLs; `saml`/`portal` redact errors
- example commands (synthetic placeholders):

```bash
jupyterlab-vault auth configure --profile acme-dev --method portal-token --region eu-north-1 \
  --portal-account-id 111122223333 --portal-role-name AWSAdministratorAccess \
  --portal-start-url https://d-xxxxxxxxxx.awsapps.com/start/ --group Acme
jupyterlab-vault auth set acme-dev --auto-renew on --cache on
jupyterlab-vault auth auto-renew status
jupyterlab-vault auth auto-renew now
jupyterlab-vault auth token acme-dev
jupyterlab-vault auth logs --lines 50
```

## Rules

- Never ask for the SAMLResponse, OAuth answer, portal token or Access keys in chat: all are bearer credentials until they expire
- AWS: report the role name, never the full assumed-role ARN: its session name is the user's e-mail address
- AWS: never write a credential to `~/.aws/credentials`: a same-named section outranks `credential_process`; remove it (one allowed edit)
- AWS: bookmarklet sends token/credentials only via `window.opener` postMessage, named tab `aws-login`, or clipboard/paste, never a URL; the AWS bridge view accepts messages only from `https://<name>.awsapps.com` and `https://<name>.portal.<region>.app.aws`
- AWS: expired session or "the access portal session ended": sign in again; with Auto-renew, HTTP 401 first tries the stored refresh token, and when none is stored or AWS refuses it, sign in again and re-enable auto-renew
- Never ask for a passkey; it stays in the user's browser or OS

## Testing

- the auth behaviour is covered by the extension test suite `jupyterlab_vault_extension/tests/test_auth_*.py` (routes, renewal, relay engine, relay routes, CLI, relay CLI, page, skill), run against a temporary HOME with synthetic fixtures; no test touches real `~/.aws/config`, state, credentials, helpers, vault, cache or log
- the original home skill suite under `~/.agents/skills/aws-authentication` remains the behaviour baseline; it runs with `python3 -m pytest -q` in that directory, zero failures and zero skips
- the Authentication tab browser checks live in the extension Galata specs `ui-tests/tests/auth.spec.ts`
- fixture and coverage details: [references/testing.md](references/testing.md)

## References

- [references/bridge.md](references/bridge.md) - auth routes, page UI, state/vault layout, renewal flow, CLI contract, logs
- [references/onboarding.md](references/onboarding.md) - helpers, resolution, fresh-HOME CLI and page self-service, opening the Authentication tab, resilience
- [references/access-portal.md](references/access-portal.md) - portal-token profiles, bookmarklet, auto-renew and stored refresh-token approval
- [references/azure-saml.md](references/azure-saml.md) - Azure SAML keys, passkey flow, session layout, credentials cleanup
- [references/static-vault.md](references/static-vault.md) - static keys, helper and cache behavior
- [references/azlogin.md](references/azlogin.md) - headless Chrome SAML login, MFA, options, troubleshooting
- [references/auth-relay.md](references/auth-relay.md) - OAuth and SAML relay: commands, views, bookmarklet, checks, limits
- [references/testing.md](references/testing.md) - extension suite, baseline suite, fixtures and browser checks
- package layout: `.agents/skills/aws-authentication/` (`SKILL.md`, `references/`, `scripts/`); extension code in `jupyterlab_vault_extension/auth/` and `jupyterlab_vault_extension/tests/test_auth_*.py`
