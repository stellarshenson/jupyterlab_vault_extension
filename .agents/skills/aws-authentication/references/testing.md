# Testing and fixture reference

Two suites cover the auth feature: the extension suite in `jupyterlab_vault_extension/tests/test_auth_*.py` with the Galata browser specs in `ui-tests/tests/auth.spec.ts`, and the original home skill suite in `~/.agents/skills/aws-authentication` that remains the behaviour baseline. Both use temporary HOMEs and synthetic fixtures, never the real `~/.aws/config`, `~/.cache/aws-authentication`, `~/.aws/credentials`, credential helpers or vault.

## Contents

- [Running the suites](#running-the-suites)
- [Fixture HOME and isolation](#fixture-home-and-isolation)
- [Extension route and CLI coverage](#extension-route-and-cli-coverage)
- [Extension page and browser coverage](#extension-page-and-browser-coverage)
- [Baseline home skill suite](#baseline-home-skill-suite)

## Running the suites

```bash
cd <jupyterlab_vault_extension repository>
python3 -m pytest -q \
  jupyterlab_vault_extension/tests/test_auth_routes.py \
  jupyterlab_vault_extension/tests/test_auth_renewal.py \
  jupyterlab_vault_extension/tests/test_auth_relay_engine.py \
  jupyterlab_vault_extension/tests/test_auth_relay_routes.py \
  jupyterlab_vault_extension/tests/test_auth_cli.py \
  jupyterlab_vault_extension/tests/test_auth_relay_cli.py \
  jupyterlab_vault_extension/tests/test_auth_page.py \
  jupyterlab_vault_extension/tests/test_auth_skill.py
```

- every suite must pass with zero failures and zero skips; no `skip`/`xfail` markers appear in the auth test files
- browser checks live in `ui-tests/tests/auth.spec.ts` and run through the Galata test server; they cover the Authentication tab, the vault panel authentication button, the four palette commands, the three bridge views, the bookmarklets and the terse route error, and assert that no request goes to the old standalone bridge port
- the baseline home skill suite runs from its own directory:

```bash
cd ~/.agents/skills/aws-authentication
python3 -m pytest -q
```

- home baseline runs with zero failures and zero skips; its source, references and tests are unchanged after the move into the extension

## Fixture HOME and isolation

- `jupyterlab_vault_extension/tests/auth_support.py` provides shared fixtures for the route and renewal tests: a temporary `HOME`, synthetic `~/.aws/config` and `~/.cache/aws-authentication/aws-login-bridge-state.json`, helper builders for portal, SAML and static profile sections, `iso()` timestamps and a minimal in-process vault stub (`auth_vault`)
- synthetic fixtures use example tenant and app UUIDs, 12-digit account ids, regions such as `eu-north-1`, `eu-west-1` and `eu-central-1`, and synthetic portal start URLs; no test reaches AWS, Azure or another network endpoint
- fixture helpers point at the bundled `scripts/aws-session-credential-vault` and `scripts/aws-credential-vault`; there is no symlink to the real `~/.aws` helper
- fake `jupyterlab-vault` executables, fake tokens and credentials are used where needed; the tests never read or write real `~/.aws/config`, `~/.cache/aws-authentication`, `~/.aws/credentials`, `~/.aws` helpers or vault entries
- route tests run against the Jupyter server test harness (`jp_fetch`, `http_server_client`, `jp_base_url`) so they exercise the extension auth routes under `/jupyterlab-vault-extension/auth/` with real authentication and XSRF guards

## Extension route and CLI coverage

- `test_auth_routes.py` covers the auth route guards (Jupyter authentication, XSRF, `application/json` POST content type, `X-AWS-Bridge-Token` on `token`), route shapes, the four methods and profile fields, vault reads/writes, locked-vault unlock, auto-renew approval and disable, token cache persistence across restart, account and role checks, group colours, configure/config/remove/rename, owner-only state files, legacy paths read in place and migrate, error redaction, usage counters and shared helper imports
- `test_auth_renewal.py` covers the 60 s renewal tick and its server lifecycle
- `test_auth_relay_engine.py` covers the shared relay engine: address and answer validation, SAML base64 and form bodies, OAuth redirect and state checks, same-port redirects, delivery and in-memory answer clearing
- `test_auth_relay_routes.py` covers the relay routes inside the Jupyter server: state, start, address, sign-in, answer, wait, reset and stop, guards, session tokens and answer hygiene
- `test_auth_cli.py` covers `jupyterlab-vault auth` route mapping for every command, kept entry points, exit codes, validation, token-only secret output, locked-vault sign-in wait, auto-renew enable secrets and the `azlogin` missing-package path
- `test_auth_relay_cli.py` covers `relay run` with and without a tool, `relay saml` and `relay oauth`, the 10-minute wait and timeout, output formats, exit codes, the browser hook with Jupyter authentication and missing-tool handling
- `test_auth_skill.py` checks the wheel shared-data mapping for `.agents/skills/aws-authentication`, the shipped SKILL.md required names and preserved triggers, absence of old standalone server markers from SKILL.md and references, and the home entry point when present
- `test_auth_page.py` covers the served page contract: chooser, AWS master view, SAML and OAuth relay views, view switching, URL query, bookmarklets and origins, theme tokens, accessibility attributes, relay polling and route errors

## Extension page and browser coverage

- `test_auth_page.py` fetches `GET <base>/jupyterlab-vault-extension/auth/page` and `GET .../auth/favicon` through the Jupyter server; it asserts the chooser title and three cards, sidebar names, CONFIG footer, AWS master bands and rows, empty state, token icons, bookmarklets, SAML and OAuth wording, relay-state polling and token headers, view query handling, origin allowlist, `--jp-` theme tokens, 360 px one-column CSS and the terse `auth/<action> unavailable` line
- `ui-tests/tests/auth.spec.ts` runs the same views in Galata: vault panel header order and authentication button, single Authentication tab reused, palette commands and ids, bridge cards, AWS master view with seeded synthetic state, SAML and OAuth views and Delivered marker, bookmarklet round trips to the auth routes with no old-port request, 360 px light/dark layout and keyboard operation
- there is no standalone bridge server in the extension: `test_auth_page.py` and `test_auth_routes.py` guard that the auth package and page contain no HTTP server symbols and no old bridge port

## Baseline home skill suite

- `~/.agents/skills/aws-authentication` keeps the original source, references and tests as the behaviour baseline (140 tracked acceptance criteria)
- its suite uses synthetic fixtures and a temporary HOME per test; the main module covers unit and Playwright page tests for the original bridge, and the table-driven module covers 18 functional cases
- `test_bundled_helpers_portability_and_generic_sign_in`, helper resolution, fresh-HOME configure/set/sign-in/saml/portal/renew/token/logs, `azlogin` missing-package and launcher fallback, resilience and group label cases remain in that baseline
- run it with `python3 -m pytest -q` in the home skill directory with zero failures and zero skips; do not edit its source, references or tests as part of extension work
