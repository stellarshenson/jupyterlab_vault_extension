# Static vault key profiles

`static-vault` profiles serve a static IAM access key from the passkey vault through `credential_process`; they have no browser sign-in and never auto-renew. The AWS bridge view is the `view=aws` view of the `Authentication tab` at `<base>/jupyterlab-vault-extension/auth/page?view=aws`; all routes named here live under `<base>/jupyterlab-vault-extension/auth/`. Page and route mechanics: [bridge.md](bridge.md); helper resolution: [onboarding.md](onboarding.md).

## Profile and vault entry

- profile keys: `vault_service` (optional; defaults to profile name), optional `region`, and `credential_process = <resolved static helper> <vault_service>`
- example:

```ini
[profile acme-static]
region = us-east-1
credential_process = /path/to/aws-credential-vault acme-static
```

- CLI equivalent:

```bash
jupyterlab-vault auth configure --profile acme-static --method static-vault --vault-service acme-static --group Acme
```

- vault entry `aws/<vault_service>` (e.g. `aws/acme-static`): `username` = `AccessKeyId`, `password` = `SecretAccessKey`; the vault's own install helper `vault aws install` manages this entry
- profile kind is `static`; page kind label `Static key`; `DEFAULT_METHOD.static = static-vault`; method fallback `static-vault`; never auto-renew eligible
- `configure`/`POST /configure` for static writes `region` when given and `credential_process = <resolved static helper> <vault_service>`, dropping `azure_*`, `portal_*` and `sso_*` keys so the config kind agrees with the saved method; `region` is optional and empty allowed (removes the `region` key); `vault_service` defaults to profile name
- `GET /config-candidates` returns unadded static-key config sections only in candidates (not in `GET /profiles`), with `method_hint` `static-vault` when `credential_process` uses `aws-credential-vault`, and `vault_service` = last argument of that command
- member of `added: true` state entries when added through the bridge; `POST /remove` replaces state with `{"excluded": true}` and leaves config and vault entries untouched
- `POST /rename`: a static-vault `credential_process` stays byte-identical and its `aws/<vault_service>` vault entry is never renamed even when `vault_service` equals the old profile name

## Credential helper

- bundled `scripts/aws-credential-vault`: executable (`#!/usr/bin/env bash`); one `vault exec --caller "aws · ${profile:0:54}" --env AK=aws/<profile>:username --env SK=aws/<profile>:password -- <python> -I -c ...`; caller limited to 54 characters so `aws · ` stays within the vault's 60-character maximum
- prints `{"Version": 1, "AccessKeyId": "...", "SecretAccessKey": "..."}` to stdout; failure messages go to stderr only with stdout empty; values travel through the child environment, never argv
- tool lookup: `jupyterlab-vault` from `AWS_LOGIN_BRIDGE_VAULT_CLI` then PATH; Python from `AWS_LOGIN_BRIDGE_PYTHON`, `PYTHON` then PATH; absent tools exit 1 with one terse line (`aws-credential-vault: jupyterlab-vault not found; install it or set AWS_LOGIN_BRIDGE_VAULT_CLI`, or `... python3 not found; install it or set AWS_LOGIN_BRIDGE_PYTHON`)
- a locked vault raises the unlock notification first (caller `aws · <profile>`) and the `aws` call waits; no session expiry applies to a static key
- `configure` and the `configure` route write the resolved helper path into `credential_process`: env override `AWS_LOGIN_BRIDGE_VAULT_CP`, else existing `~/.aws/aws-credential-vault`, else bundled `scripts/aws-credential-vault`; the startup stale-helper refresh applies only to the session helper, so an existing `~/.aws/aws-credential-vault` stays untouched

## Page and Token cache behavior

- the AWS bridge view Sign in and `jupyterlab-vault auth sign-in` say static keys have no sign-in; the master view shows the short method label and no sign-in flow, no auto-renew control, row icon or dashboard count; `GET /profiles` reports `auto_renew: false`, `renews: null`, `renews_at: null`, `renewal: null`
- Token cache switch (`cache_token`, off by default) works for static profiles: on with the vault unlocked fills the static key entry (`AccessKeyId`, `SecretAccessKey` from `aws/<vault_service>`) into auth server memory `STATIC_KEYS` and persists `vault_synced: true`; the static key entry stays memory-only and is never written to the selected cache file (`~/.cache/aws-authentication/cache.json`, or `~/.local/state/aws-login-bridge/cache.json` while legacy paths are active); on next vault unlock the loop fills it; an unreadable or missing vault entry stays uncached without failing the switch
- off, remove and rename clear the memory cache; unreadable entries clear cache and return `None`; write failures log a secret-free warning without failing the request
- `GET /jupyterlab-vault-extension/auth/token?profile=<p>` with header `X-AWS-Bridge-Token: 1` returns 200 `{"profile": <p>, "kind": "static", "credentials": {"Version": 1, "AccessKeyId": ..., "SecretAccessKey": ...}}`; uncached/missing returns 400 with a terse message naming the profile; `jupyterlab-vault auth token P` prints compact credentials JSON; Copy secrets and cached-token icon copy the same text with `copied` cue ([bridge.md](bridge.md#page-token-cache-renewal-and-auto-renew))
- AWS bridge view Token row state text: `On · cached at the next vault unlock` when on and not cached; `On · cached and kept across bridge restarts` when cached; off text `Off · nothing kept in bridge memory`
