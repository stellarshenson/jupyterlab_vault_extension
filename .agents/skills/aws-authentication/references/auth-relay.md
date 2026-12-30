# Sign-in relay for OAuth and SAML

`jupyterlab-vault auth relay` moves the answer of a sign-in from the user's browser to a program in the lab. It knows no accounts, keeps no settings and is independent of the AWS bridge. The Generic SAML bridge and Generic OAuth bridge views of the `Authentication tab` replace the standalone relay page; the relay engine runs inside the Jupyter server under the extension auth routes `/jupyterlab-vault-extension/auth/relay-*`.

A tool such as `codex login` opens a sign-in address and waits on a localhost port in the lab. The browser runs on another machine, so the last page of the sign-in, `http://localhost:<port>/...`, cannot connect. The address of that page holds the answer. The user sends it to the matching relay view with a bookmarklet or pastes it there, and the extension requests it inside the lab.

## Commands

```bash
jupyterlab-vault auth relay run -- codex login
jupyterlab-vault auth relay run -- claude auth login
jupyterlab-vault auth relay run
jupyterlab-vault auth relay saml https://idp.example.com/sso/app --json
jupyterlab-vault auth relay oauth 'https://idp.example.com/authorize?...&redirect_uri=...&state=...'
```

The commands call the auth routes `relay-start`, `relay-address`, `relay-wait`, `relay-reset` and `relay-stop` under `<base>/jupyterlab-vault-extension/auth/`. The short name `auth-relay` remains a compatibility entry point for `run`, `saml` and `oauth`.

| Command | Result | Exit code |
|---|---|---|
| `run -- <tool> [args]` | the tool runs in the same terminal and gets the answer on its port | that of the tool; 128 + signal number when a signal ended it; 127 when the tool is not found |
| `run` | the Generic OAuth bridge view stays open for any number of sign-ins, for an address that a program elsewhere in the lab printed | 130 on Ctrl-C |
| `saml <address>` | the SAMLResponse on stdout; `--json` prints `SAMLResponse` and `RelayState` | 0; 1 after 10 minutes without an answer; 130 on Ctrl-C |
| `oauth <address>` | the returned address on stdout; the given address needs a `redirect_uri` | as `saml` |

- the Authentication tab uses the AWS cube icon; the Generic SAML bridge sidebar row is a document with `</>`, and the Generic OAuth bridge row is a blue card
- wrong usage exits 2
- Ctrl-C before relay-start is sent ends the command at once and sends no request; while relay-start is in flight it takes effect after the server's reply, at most 10 seconds later when the server does not answer, and the command then stops its sign-in; during the final stop it waits for the stop request
- stderr holds the page address and errors, never the answer
- `saml` and `oauth` print a bearer secret: pass it to the program that needs it, never into chat or a log
- an agent runs the command as a background job and tells the user to open the printed page address, or the Authentication tab with `Open OAuth bridge` or `Open SAML bridge`

## The relay views

Open the Authentication tab from the vault panel authentication button or the command palette (`Open SAML bridge`, `Open OAuth bridge`), or open the printed address `<base>/jupyterlab-vault-extension/auth/page?view=<saml|oauth>`. The page is the same Authentication page; a view reads and writes its relay routes with the session token from `relay-state`.

The address field, `Sign in`, the bookmarklet and the section `2. Paste the answer` (answer field and `Deliver`) are visible from the start, after a reload and in every state. The status line at the top shows one of: waiting for a sign-in address, ready to sign in, waiting for the sign-in, answer delivered, refused with the reason, the code is taken in the terminal, the command has ended.

1. Run the command; it prints the view address on stderr. Open that address or choose the matching view in the Authentication tab
2. A tool that uses `BROWSER` fills in its address. If the field stays empty, paste the address that the terminal shows
3. Click `Sign in` once. It takes the address in the field and opens it in a new tab
4. Click the bookmarklet on the last page of the sign-in, which often cannot connect; for `saml` on the page that holds the SAML response. Without the bookmarklet copy the whole address of that page, or the SAMLResponse, paste it under `2. Paste the answer` and click `Deliver`
5. Continue in the terminal

- after `Sign in` opened its tab, the status line says `Waiting for the sign-in at <host>. ...` with a dot in the busy colour for 60 seconds, and the chooser card says that it waits. Another click on `Sign in` starts a new 60 seconds. The waiting status ends at once on a delivered answer, a provider error, `Start over`, another address, or the end of the command. A blocked tab, a refused `Sign in` and a sign-in that takes its code in the terminal show no waiting status
- the 60 seconds are a status of the page only: the ready text shows again, the command keeps its own wait (10 minutes for `saml` and `oauth`), and a later answer is still accepted
- after a delivery that the provider and the program did not refuse, the status line is green (`Answer delivered. Continue in the terminal.`) and `✓ Delivered` stands next to `Deliver`, also when the command has ended
- another address can replace the present one at any time with `run`, also after a delivery: paste it and click `Sign in`. A paste replaces the address in the field
- `Start over`, only in the `run` modes (`run-tool` and `run-any`), empties the address, the answer and the status in the view. The command keeps running
- `saml` and `oauth` get their address from the command: the field is read-only, and the view refuses another address and a reset
- an address from the tool does not overwrite text that the user typed in the field
- when the command has ended, the status line says so; start the command again to receive a new answer

## Bookmarklet

`Sign-in to lab` is dragged to the bookmarks bar once and works for every later command of the same lab address. It sends the form fields `SAMLResponse` and `RelayState` of the open page, or the page address when there is no SAMLResponse. On the browser's own page "This site can't be reached" it sends the address that the browser could not open.

- the delivery from the page that cannot connect was tested in Chromium 161 and Google Chrome 159 only
- the bookmarklet posts the answer to the relay view only from the tab that `Sign in` opened last; the view ignores every other window
- from another tab, or when the provider separates its tab from the opener, it copies the answer after at most one second; paste it in the relay view
- where the browser refuses the copy, as on every `http` page that is not localhost, it shows the answer selected in a text field: copy it there and paste it in the relay view
- the relay view closes the sign-in tab after it took the answer
- when the relay view refuses the answer, the sign-in page shows the reason; open the right page in that tab and click again. Re-drag the bookmarklet from the view when the page came from an older lab address
- the bookmarklet never posts to the AWS routes unless the answer came from an allowed AWS origin; generic SAML and OAuth answers use the relay routes on the JupyterLab origin

## What it checks

- sign-in address: `https`, or `http` on localhost
- answer of `run` and `oauth`: scheme, host, port and path of the `redirect_uri` and the same `state`; `localhost`, `127.0.0.1` and `::1` count as one host. A refused answer is not sent
- SAML answer: base64 text, or a form body with `SAMLResponse=`, that decodes to XML with a `Response` root. The signature is not checked; the receiving program does that
- `run` requests the answer once and follows redirects only on the same localhost port. An answer with `error=` is delivered too, and the view shows the error
- a new address replaces the present one; an answer that belongs to the replaced or removed address is refused
- the relay engine runs in the Jupyter server, not on a listening port of its own; every relay route needs Jupyter authentication, a POST needs `application/json`, and `relay-address`, `relay-sign-in`, `relay-answer`, `relay-reset` and an active `relay-wait` require the token of this run (`X-Auth-Relay-Token`)

## Limits

- a SAML site that uses the response at once shows no page to capture it from
- an answer that is sent as a form POST to localhost, stands in the `#` part of the address, or goes to `https://localhost` cannot be relayed
- a sign-in without an `http` localhost `redirect_uri` takes its code in the terminal; the view says so
- two addresses with the same `redirect_uri` and no `state` cannot be told apart when the answer is pasted
- the browser must allow pop-ups for the page; the view says when a new tab was blocked
- a tool that shows a device code needs no relay
- run the relay command from the lab terminal so it finds the right Jupyter server; the view address is printed on stderr
- tested with codex 0.163.0 and claude 2.1.358 only, with a refused sign-in (`error=access_denied`); a completed sign-in was not tested

## Code

- `jupyterlab_vault_extension/auth/relay.py` - one shared relay engine, session state machine, validation and in-memory answer; standard library only, no import from the AWS modules
- `jupyterlab_vault_extension/auth/handlers.py` - the relay routes under `/jupyterlab-vault-extension/auth/`
- `jupyterlab_vault_extension/auth/cli.py` - `jupyterlab-vault auth relay run|saml|oauth` and the kept `auth-relay` entry point
- `jupyterlab_vault_extension/auth/page.py` - the Generic SAML bridge and Generic OAuth bridge views of the Authentication page
- `scripts/auth-relay-browser` - `run` sets `BROWSER` to it; it hands the sign-in address to the `relay-address` route through `AUTH_RELAY_URL`, `AUTH_RELAY_TOKEN` and, when present, `AUTH_RELAY_AUTHORIZATION`
- `jupyterlab_vault_extension/tests/test_auth_relay_engine.py`, `test_auth_relay_routes.py`, `test_auth_relay_cli.py`
