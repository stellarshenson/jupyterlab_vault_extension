"""The Authentication page and favicon routes, and the static page contract."""

import json
import re
from pathlib import Path

import pytest
import tornado.httpclient
from jupyter_server.utils import url_path_join

from .auth_support import auth_env


def auth_path(jp_base_url, action):
    return url_path_join(jp_base_url, "jupyterlab-vault-extension", "auth", action)


async def login_cookie(http_server_client, jp_serverapp, jp_base_url):
    token = jp_serverapp.identity_provider.token
    r = await http_server_client.fetch(
        auth_path(jp_base_url, "profiles"), headers={"Authorization": f"token {token}"})
    assert r.code == 200
    for raw in r.headers.get_list("Set-Cookie"):
        pair = raw.split(";", 1)[0]
        if pair.startswith("username-"):
            return pair
    raise AssertionError(f"no login cookie in {r.headers.get_list('Set-Cookie')}")


async def page_html(jp_fetch):
    r = await jp_fetch("jupyterlab-vault-extension", "auth", "page")
    assert r.code == 200
    assert r.headers["Content-Type"] == "text/html; charset=utf-8"
    assert r.headers["Cache-Control"] == "no-store"
    html = r.body.decode("utf-8")
    assert html.startswith("<!doctype html>")
    return html


# --------------------------------------------------------------------------- #
# route registration and guards
# --------------------------------------------------------------------------- #


def test_page_and_favicon_are_get_routes():
    from jupyterlab_vault_extension.auth import handlers

    assert handlers.ROUTES["page"] == ("GET",)
    assert handlers.ROUTES["favicon"] == ("GET",)
    assert handlers._ACTIONS["page"]["raw"] == "text/html; charset=utf-8"
    assert handlers._ACTIONS["favicon"]["raw"] == "image/svg+xml"


async def test_auth_page_and_favicon_need_jupyter_authentication(http_server_client, jp_base_url):
    for action in ("page", "favicon"):
        for method, kw in (("GET", {}), ("HEAD", {}), ("OPTIONS", {}),
                           ("POST", {"body": json.dumps({}), "headers": {
                               "Cookie": "_xsrf=x", "X-XSRFToken": "x",
                               "Content-Type": "application/json"}})):
            with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
                await http_server_client.fetch(auth_path(jp_base_url, action), method=method, **kw)
            assert exc.value.code == 403, (action, method)
            if method != "HEAD":
                assert isinstance(json.loads(exc.value.response.body), dict), (action, method)


async def test_auth_page_serves_to_a_session_cookie(http_server_client, jp_serverapp, jp_base_url):
    cookie = await login_cookie(http_server_client, jp_serverapp, jp_base_url)
    r = await http_server_client.fetch(auth_path(jp_base_url, "page"), headers={"Cookie": cookie})
    assert r.code == 200
    assert r.headers["Content-Type"] == "text/html; charset=utf-8"
    assert r.headers["Cache-Control"] == "no-store"
    assert "Choose a bridge" in r.body.decode("utf-8")
    r = await http_server_client.fetch(auth_path(jp_base_url, "favicon"), headers={"Cookie": cookie})
    assert r.code == 200
    assert r.headers["Content-Type"] == "image/svg+xml"


async def test_auth_page_non_get_methods_follow_the_route_table(jp_fetch):
    for action in ("page", "favicon"):
        with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
            await jp_fetch("jupyterlab-vault-extension", "auth", action, method="POST",
                           body=json.dumps({}), headers={"Content-Type": "application/json"})
        assert exc.value.code == 404
        assert json.loads(exc.value.response.body) == {"error": "not found"}
        with pytest.raises(tornado.httpclient.HTTPClientError) as exc:
            await jp_fetch("jupyterlab-vault-extension", "auth", action, method="OPTIONS")
        assert exc.value.code == 405
        assert json.loads(exc.value.response.body) == {"error": "method not allowed"}


async def test_auth_favicon_is_the_aws_cube_svg(jp_fetch):
    from jupyterlab_vault_extension.auth import page

    r = await jp_fetch("jupyterlab-vault-extension", "auth", "favicon")
    assert r.code == 200
    assert r.headers["Content-Type"] == "image/svg+xml"
    assert r.headers["Cache-Control"] == "no-store"
    body = r.body.decode("utf-8")
    assert body == page.ICON
    assert body.lstrip().startswith("<svg")
    for part in ('viewBox="0 0 32 32"', "#ffb84d", "#f90", "#c76f00"):
        assert part in body


async def test_auth_page_answers_every_documented_view_value(jp_fetch):
    from jupyterlab_vault_extension.auth import page

    for view in ("chooser", "aws", "saml", "oauth"):
        r = await jp_fetch("jupyterlab-vault-extension", "auth", "page", params={"view": view})
        assert r.code == 200 and r.body.decode("utf-8") == page.PAGE
    html = page.PAGE
    for placeholder in ("__LOCALE__", "__PORTAL_RE__", "__AWS_REGIONS__", "__TOKEN__"):
        assert placeholder not in html, placeholder


# --------------------------------------------------------------------------- #
# static page contract
# --------------------------------------------------------------------------- #


async def test_auth_page_chooser_cards_sidebar_and_bridge_labels(jp_fetch):
    html = await page_html(jp_fetch)
    for text in (
        "Choose a bridge",
        "Each bridge keeps its own sign-in flow and its own page here.",
        "AWS Authentication Bridge",
        "Signs in the configured AWS profiles: access portal tokens, Azure SAML passkey and static keys.",
        "Generic SAML bridge",
        "Brings a SAMLResponse from a SAML provider back to a program in the lab.",
        "Generic OAuth bridge",
        "Brings an OAuth sign-in answer back to a program waiting on a localhost callback.",
        "Open",
        "No profiles yet",
        "No sign-in waiting",
        'aria-label="Open AWS Authentication Bridge"',
        'aria-label="Open Generic SAML bridge"',
        'aria-label="Open Generic OAuth bridge"',
        "AWS bridge",
        "Generic SAML bridge",
        "Generic OAuth bridge",
        "CONFIG",
    ):
        assert text in html, text
    assert html.count("data-open-bridge=") >= 6
    assert 'id="chooser-status-aws" role="status"' in html
    assert 'id="chooser-status-saml" role="status"' in html
    assert 'id="chooser-status-oauth" role="status"' in html
    assert 'id="nav-aws" type="button" data-bridge-nav="aws"' in html
    assert 'id="nav-saml" type="button" data-bridge-nav="saml"' in html
    assert 'id="nav-oauth" type="button" data-bridge-nav="oauth"' in html
    assert 'id="nav-config"' in html and "<footer class=\"al-side-foot\">" in html


async def test_auth_page_aws_master_bands_rows_empty_state_and_bookmarklets(jp_fetch):
    html = await page_html(jp_fetch)
    for text in (
        ">Profile<", ">Authentication method<", ">Session<", ">How to sign in<",
        ">Account<", ">Role<", ">Region<", ">Best method<", ">Fallback<", ">Session<",
        ">Credentials<", ">Renewal<", ">Token<", ">Auto-renew<",
        "No profiles yet", "Open CONFIG in the footer to add a profile.",
        "AWS SAML to lab", "AWS portal to lab", "Copy",
        "Cached secret in bridge memory - click to copy", "Token synced to the vault",
        "renew now", "Sign in", "Start over",
    ):
        assert text in html, text
    assert "pbmHref(profile)" in html
    assert "?view=aws&profile=" in html
    assert "function tokenIconsHtml(p)" in html
    for text in (
        "Click <b>Sign in</b>; use your passkey on the Azure tab.",
        "On the portal page, click the bookmark.",
        "No portal session: the bookmark sends <b>Access keys</b>.",
        "Drag to the bookmarks bar once, or copy it into a new bookmark.",
        "Run <b>azlogin ${esc(p.name)}</b> in a terminal.",
        "Unlock the vault if asked, then approve the phone MFA prompt.",
        "azlogin saves the session to the vault; the session above turns <b>Signed in</b>.",
        "Unlock the passkey vault when asked.",
        "Authentication tab, AWS bridge",
    ):
        assert text in html, text
    assert html.count("Drag to the bookmarks bar once, or copy it into a new bookmark.") == 2
    for text in (
        "Credentials renew until the portal session ends",
        "permission set session duration",
        "A browser tab opens on the Azure sign-in",
        "paste it into a new bookmark",
        "paste it as the URL of a new bookmark",
        "The bridge is not used for this method",
        "writes the session to the passkey vault",
        "the static key does not expire or renew",
        "the bridge does not hold a session for it",
        "approve the phone MFA prompt in the terminal",
        "Enter your Azure password",
        "Auto-renew</b> above renews",
        "duration is set in AWS; no renewal",
        "Reads a static key through",
        "the key does not expire or renew",
        "AWS login tab",
        "AWS login bridge",
    ):
        assert text not in html, text


async def test_auth_page_saml_and_oauth_views_wording_and_paste_form(jp_fetch):
    html = await page_html(jp_fetch)
    for text in (
        "Generic SAML bridge",
        "Bring a SAMLResponse from a SAML provider to a program in the lab.",
        "Generic OAuth bridge",
        "Bring an OAuth sign-in answer to a program waiting on a localhost callback.",
        "Sign-in address",
        "Sign in",
        "Bookmarklet",
        "Sign-in to lab",
        "Copy",
        "2. Paste the answer",
        "Deliver",
        "Delivered",
        "The command prints this address when a program needs a SAML sign-in.",
        "On the page that holds the SAML response, click it to send the SAMLResponse and RelayState back.",
        "The program in the lab waits on a localhost port; the extension hands the returned address to it.",
        "On the page that says it cannot connect, click it to send the address back.",
        "Paste the SAMLResponse, or the form body that holds it",
        "Paste the address of the last sign-in page",
        'id="saml-address"',
        'id="oauth-address"',
        'id="saml-answer"',
        'id="oauth-answer"',
        'id="saml-delivered" hidden',
        'id="oauth-delivered" hidden',
    ):
        assert text in html, text
    assert "Waiting for a sign-in address." in html
    assert ("Waiting for the sign-in at ${host}. Then send the answer as described below. "
            "Keep this page open.") in html
    assert "SIGNIN_ABANDON_MS = 60000" in html
    assert "This answer belongs to another sign-in. Sign in again from this page." in html
    assert "This address is not complete, or its server name is wrong." in html
    assert "Answer delivered" in html and ", and the program took it" in html
    assert "This sign-in does not return to the lab. Sign in at " in html
    assert "The command has ended. The terminal shows the result." in html
    assert "The sign-in provider refused" in html
    assert "RELAY_RUN_MODES = ['run-tool', 'run-any']" in html


async def test_auth_page_polls_and_posts_relay_routes_with_tokens(jp_fetch):
    html = await page_html(jp_fetch)
    for text in (
        "relay-state?view=",
        "relay-sign-in",
        "relay-answer",
        "relay-reset",
        "'X-XSRFToken': xsrf",
        "'X-Auth-Relay-Token': token",
        "'Content-Type': 'application/json'",
        "setTimeout(relayTick, 1000)",
        "const token = (R.state && R.state.token) || ''",
        "field.readOnly = !RELAY_RUN_MODES.includes(s.mode)",
        "window.open('', '_blank')",
        "new URL(text.replace(/\\s/g, ''))",
    ):
        assert text in html, text


async def test_auth_page_view_switching_and_url_query(jp_fetch):
    html = await page_html(jp_fetch)
    for text in (
        "new URLSearchParams(location.search)",
        "q.get('view')",
        "const VIEWS = ['chooser', 'aws', 'saml', 'oauth']",
        "u.searchParams.set('view', view)",
        "history[replace ? 'replaceState' : 'pushState']",
        "addEventListener('popstate'",
        'id="app" data-view="chooser"',
        'data-view-panel="chooser"',
        'data-view-panel="aws"',
        'data-view-panel="saml"',
        'data-view-panel="oauth"',
        "aria-current",
        "row.setAttribute('aria-current', 'page')",
    ):
        assert text in html, text
    assert "renderSidebar" in html
    assert "const showGroups = currentView === 'aws';" in html


async def test_auth_page_bookmarklets_and_aws_payload_origins(jp_fetch):
    html = await page_html(jp_fetch)
    for text in (
        "SAMLResponse",
        "RelayState",
        "auth-relay-heard",
        "authRelayRefused",
        "navigator.clipboard.writeText",
        "window.opener",
        "postMessage",
        "location.origin",
        "AWS_SAML_ORIGIN",
        "AWS_PORTAL_ORIGIN",
        "AWS_SAML_ORIGIN.test(e.origin)",
        "AWS_PORTAL_ORIGIN.test(e.origin)",
    ):
        assert text in html, text
    portal_line = next(line for line in html.splitlines() if line.startswith("const AWS_PORTAL_ORIGIN ="))
    assert "awsapps\\.com" in portal_line
    assert "portal\\.[a-z0-9-]+\\.app\\.aws" in portal_line
    assert "signin" not in portal_line and "amazonaws" not in portal_line
    saml_line = next(line for line in html.splitlines() if line.startswith("const AWS_SAML_ORIGIN ="))
    assert "signin\\.aws\\.amazon\\.com" in saml_line
    assert "secret" not in portal_line.lower()


async def test_auth_page_has_no_standalone_server_symbols(jp_fetch):
    from jupyterlab_vault_extension.auth import page

    html = await page_html(jp_fetch)
    for banned in ("8765", "/proxy/", "http.server", "ThreadingHTTPServer",
                   "BaseHTTPRequestHandler", "127.0.0.1:8765", "proxy/8765"):
        assert banned not in html, banned
    auth_dir = Path(page.__file__).parent
    for path in auth_dir.glob("*.py"):
        text = path.read_text()
        for banned in ("8765", "/proxy/", "http.server", "ThreadingHTTPServer",
                       "BaseHTTPRequestHandler"):
            assert banned not in text, (path.name, banned)


async def test_auth_page_route_errors_are_one_terse_line(jp_fetch):
    html = await page_html(jp_fetch)
    assert 'id="route-error" role="alert"' in html
    assert "function showRouteError(action, status)" in html
    assert "el.textContent = 'auth/' + action + ' unavailable (' + status + ')'" in html
    assert "showRouteError(action, '404')" in html
    assert "showRouteError(action, 'network')" in html
    assert "throw 'auth/' + action + ' unavailable (404)'" in html
    assert "throw 'auth/' + action + ' unavailable (network)'" in html
    assert "async function authFetch(route, opts)" in html
    assert "traceback" not in html.lower()
    assert "innerHTML = innerHTML" not in html
    assert html.count("await fetch(") == 1  # the wrapper itself is the only raw fetch call


async def test_auth_page_add_configuration_modal_help_labels_and_chip(jp_fetch):
    html = await page_html(jp_fetch)
    for text in (
        'class="al-cfg-overlay" id="cfg-add-layer"',
        'class="al-cfg-add" id="cfg-add" role="dialog" aria-modal="true" aria-labelledby="cfg-add-title" tabindex="-1"',
        'id="cfg-add-title">Add configuration<',
        'id="cfg-add-cancel" type="button">Cancel<',
        'id="cfg-add-submit" type="button">Add<',
        'id="cfg-add-error" role="alert"',
        'class="al-cfg-overlay al-cfg-help-overlay" id="cfg-add-help-layer"',
        'id="cfg-add-help-title">Where to get the values<',
        'id="cfg-add-help-close" type="button">Close<',
        'id="cfg-add-help-dialog" role="dialog" aria-modal="true" aria-labelledby="cfg-add-help-title" tabindex="-1"',
        ".al-cfg-overlay{position:fixed;inset:0;z-index:70;",
        "background:color-mix(in srgb,black 45%,transparent);",
        ".al-cfg-help-overlay{z-index:75}",
        ".al-cfg-add-fields{display:grid;grid-template-columns:170px minmax(0,1fr);",
        ".al-help-link{display:inline-flex;",
        ".al-help-link:hover{text-decoration:underline}",
        ".al-help-link:focus-visible{outline:2px solid var(--jp-brand-color1);outline-offset:1px}",
        ".al-cfg-help-body li.is-target{background:color-mix(in srgb,var(--jp-brand-color1) 12%,transparent);",
        ".al-cfg-add-fields{grid-template-columns:1fr}",
    ):
        assert text in html, text
    # The footer holds only Cancel and Add; help links live beside difficult method fields.
    assert 'id="cfg-add-help"' not in html
    assert '<button class="al-btn" id="cfg-add-help"' not in html
    assert '<button class="al-btn" id="cfg-add-cancel" type="button">Cancel<' in html
    assert '<button class="al-btn accept" id="cfg-add-submit" type="button">Add<' in html
    for text in (
        "function addLabelRow(label, forId, helpKey) {",
        'if (!helpKey) return `<div class="al-add-label"><label for="${esc(forId)}">${esc(label)}</label></div>`;',
        "const text = esc('help: where to get ' + label);",
        'class="al-help-link" type="button" data-help="${esc(helpKey)}" title="${text}" aria-label="${text}">help</button>',
        "function addField(label, id, title, placeholder, helpKey) {",
        "function addRegionCombo(id, title) {",
        "addLabelRow('Profile name', 'cfg-add-profile')",
        "addLabelRow('Authentication method', 'cfg-add-method')",
        "addLabelRow('Group', 'cfg-add-group')",
        "addLabelRow('Vault category', 'cfg-add-category')",
        "f('Azure tenant id', 'cfg-add-azure-tenant', 'Azure AD tenant id (GUID) for the SAML sign-in', 'tenant GUID', 'azure-tenant')",
        "f('Azure app id URI', 'cfg-add-azure-app', 'Azure SAML application identifier URI of the federated app', 'api://app', 'azure-app')",
        "f('Azure username', 'cfg-add-azure-user', 'Azure account username for azlogin password plus MFA', 'user@example.com')",
        "f('Azure vault service', 'cfg-add-azure-vault', 'Vault entry holding the Azure password used by azlogin', 'azure/username', 'azure-vault')",
        "f('Default role ARN', 'cfg-add-azure-role', 'AWS IAM role ARN assumed after the SAML sign-in', 'role ARN', 'azure-role')",
        "addRegionCombo('cfg-add-saml-region', 'AWS region for the profile, for example eu-north-1')",
        "f('Portal account id', 'cfg-add-portal-account', '12-digit AWS account id of the access portal role', '123456789012', 'portal-account')",
        "f('Portal role name', 'cfg-add-portal-role', 'IAM Identity Center permission set name without the AWSReservedSSO_ prefix', 'AWSAdministratorAccess', 'portal-role')",
        "f('Portal start URL', 'cfg-add-portal-start', 'Access portal start URL, https://<id>.awsapps.com/start/', 'https://d-xxxxxxxxxx.awsapps.com/start/', 'portal-start')",
        "addRegionCombo('cfg-add-portal-region', 'AWS region for the profile, for example eu-central-1')",
        "f('Vault service', 'cfg-add-static-service', 'Vault entry name for aws-credential-vault; optional, defaults to the profile name', 'profile name', 'static-service')",
        "addRegionCombo('cfg-add-static-region', 'AWS region for the profile; optional for static keys')",
        "const helpLink = e.target.closest('.al-help-link');",
        "if (helpLink) { openHelpDialog(helpLink.dataset.help, helpLink); return; }",
        "function openHelpDialog(key, trigger) {",
        "helpTrigger = trigger || null;",
        "for (const el of body.querySelectorAll('.is-target')) el.classList.remove('is-target');",
        'const entry = key ? body.querySelector(\'[data-help-entry="\' + key + \'"]\') : null;',
        "entry.classList.add('is-target');",
        "entry.scrollIntoView({block: 'center'});",
        "entry.focus({preventScroll: true});",
        "const trigger = helpTrigger;",
        "if (trigger && trigger.isConnected && trigger.getClientRects().length) { trigger.focus(); return; }",
        "const dialog = $('cfg-add');",
        "if (dialog && addOpen) dialog.focus();",
    ):
        assert text in html, text
    # Only the eight difficult method fields pass a help key.
    for key in ('azure-tenant', 'azure-app', 'azure-vault', 'azure-role',
                'portal-account', 'portal-role', 'portal-start', 'static-service'):
        assert f"'{key}')" in html, key
    # Profile name, Authentication method, Group, Vault category, Azure username
    # and Region pass no help key.
    for no_help in (
        "addLabelRow('Profile name', 'cfg-add-profile',",
        "addLabelRow('Authentication method', 'cfg-add-method',",
        "addLabelRow('Group', 'cfg-add-group',",
        "addLabelRow('Vault category', 'cfg-add-category',",
        "'azure-username')",
        "'azure-region')",
        "'portal-region')",
        "'static-region')",
        "function addRegionCombo(id, title, helpKey) {",
    ):
        assert no_help not in html, no_help
    # Duration hours and Remember me are gone from the modal and its help entries.
    from jupyterlab_vault_extension.auth import page
    for gone in (
        "Duration hours", "Remember me", "Duration / Remember", "12 / true",
        "azure-duration", "azure-remember",
        "cfg-add-azure-duration", "cfg-add-azure-remember",
        "azure_default_duration_hours", "azure_default_remember_me",
    ):
        assert gone not in page.PAGE, gone
    # The help link's accessible name keeps the visible lowercase word help.
    assert "'Where to get ' + label" not in html
    assert "'Help: where to get ' + label" not in html
    # Both modal overlays share the dark scrim that stays dark in light and dark themes.
    overlay_rule = re.search(r"\.al-cfg-overlay\{([^}]*)\}", html)
    assert overlay_rule and "background:color-mix(in srgb,black 45%,transparent)" in overlay_rule.group(1)
    assert "color-mix(in srgb,var(--jp-ui-font-color0) 45%,transparent)" not in html
    # The Help body wraps long inline examples inside the dialog.
    help_body_rule = re.search(r"\.al-cfg-help-body\{([^}]*)\}", html)
    assert help_body_rule and "overflow-wrap:anywhere" in help_body_rule.group(1)
    # Common fields have their own section before the Azure SAML fields, and
    # Authentication method names all four choices.
    headings = (
        "<h3>Common fields</h3>",
        "<h3>Azure SAML fields</h3>",
        "<h3>Access portal fields</h3>",
        "<h3>Static key fields</h3>",
    )
    positions = [html.index(heading) for heading in headings]
    assert positions == sorted(positions), positions
    common = html.split(headings[0], 1)[1].split(headings[1], 1)[0]
    for key in ('profile', 'method', 'group', 'category'):
        assert f'id="help-{key}" data-help-entry="{key}" tabindex="-1"' in common, key
    azure = html.split(headings[1], 1)[1].split(headings[2], 1)[0]
    assert 'id="help-profile"' not in azure and 'id="help-method"' not in azure
    assert 'id="help-azure-tenant"' in azure
    for choice in (
        "Azure SAML passkey (bridge)",
        "Azure SAML password + MFA (azlogin)",
        "Access portal token (bridge)",
        "Static key vault",
    ):
        assert choice in html, choice
    # A successful Add returns focus to the Add configuration button after renderAll().
    add_config = html.split("async function onAddConfig(btn) {", 1)[1].split("\nconst ADD_HELP_HTML", 1)[0]
    assert add_config.index("renderAll();") < add_config.index("const toggle = $('cfg-add-toggle'); if (toggle) toggle.focus();")
    assert "e.target.closest('#cfg-add-help')" not in html
    assert "const btn = $('cfg-add-help');" not in html
    help_keys = (
        'profile', 'method', 'group', 'category',
        'azure-tenant', 'azure-app', 'azure-username', 'azure-vault',
        'azure-role', 'azure-region',
        'portal-account', 'portal-role', 'portal-start', 'portal-region',
        'static-service', 'static-region',
    )
    assert len(help_keys) == 16
    for key in help_keys:
        assert f'id="help-{key}" data-help-entry="{key}" tabindex="-1"' in html, key
    assert len(re.findall(r'<li id="help-[a-z-]+" data-help-entry="[a-z-]+"', html)) == 16
    for origin in (
        "Microsoft Entra ID",
        "Tenant ID",
        "Application ID URI",
        "Enterprise applications",
        "Microsoft Entra admin center",
        "IAM Identity Center",
        "aws configure get azure_tenant_id",
        "aws configure get azure_app_id_uri",
        "aws configure get azure_default_role_arn",
        "aws configure get portal_account_id",
        "aws configure get portal_role_name",
        "aws configure get portal_start_url",
        "jupyterlab-vault vault add",
        "portal_account_id",
        "portal_role_name",
        "portal_start_url",
    ):
        assert origin in html, origin
    for example in (
        "Example profile: acme-dev-readonly",
        "<tr><td>Profile name</td><td>acme-dev-readonly</td></tr>",
        "<tr><td>Method</td><td>Azure SAML</td></tr>",
        "<tr><td>Group / Vault category</td><td>Acme / Work/Acme</td></tr>",
        "<tr><td>Azure tenant id</td><td>11111111-2222-3333-4444-555555555555</td></tr>",
        "<tr><td>Azure app id URI</td><td>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</td></tr>",
        "<tr><td>Azure username</td><td>user@example.com</td></tr>",
        "<tr><td>Azure vault service</td><td>azure/example</td></tr>",
        "<tr><td>Default role ARN</td><td>arn:aws:iam::100000000003:role/AdministratorAccess</td></tr>",
        "<tr><td>Region</td><td>eu-north-1</td></tr>",
        "123456789012",
        "AWSAdministratorAccess",
        "https://d-xxxxxxxxxx.awsapps.com/start/",
        "acme-static",
    ):
        assert example in html, example
    assert "'saml-passkey': {label: 'Azure SAML · passkey (bridge)', short: 'Azure SAML'," in html
    assert "'saml-azlogin': {label: 'Azure SAML · password + MFA (azlogin)', short: 'Azure SAML'," in html
    assert "short: 'azlogin'" not in html
    assert "function configured(p) {" in html
    assert "if (!groupKey(p)) return false;" in html
    assert "const m = methodKeyOf(p);" in html
    assert "return !!p.setup_link_set || m === 'saml-azlogin' || m === 'static-vault';" in html
    lowered = html.lower()
    for real in ("delaval", "konrad", "jelenext", "be55e3d7", "5da1c951", "azure/delaval",
                 "456104590726", "348800178202", "482903906870"):
        assert real not in lowered, real


async def test_auth_page_accessibility_and_theme_tokens(jp_fetch):
    html = await page_html(jp_fetch)
    for text in (
        "<button class=\"al-btn accept\" type=\"button\" data-open-bridge=\"aws\" aria-label=\"Open AWS Authentication Bridge\">Open</button>",
        "<button class=\"al-btn accept\" type=\"button\" data-open-bridge=\"saml\" aria-label=\"Open Generic SAML bridge\">Open</button>",
        "<button class=\"al-btn accept\" type=\"button\" data-open-bridge=\"oauth\" aria-label=\"Open Generic OAuth bridge\">Open</button>",
        'id="nav-aws" type="button"',
        'id="nav-saml" type="button"',
        'id="nav-oauth" type="button"',
        'id="saml-sign-in" type="button"',
        'id="oauth-sign-in" type="button"',
        'id="saml-deliver" type="button"',
        'id="oauth-deliver" type="button"',
        'aria-label="Copy the Sign-in to lab bookmarklet"',
        "role=\"status\"",
        'aria-live="polite"',
        "button:focus-visible",
        "function parentThemeLight()",
        "getComputedStyle(window.parent.document.documentElement)",
        "document.documentElement.style.setProperty(t, v)",
        "matchMedia('(prefers-color-scheme: dark)')",
        ":root[data-theme=dark]",
        "@media (prefers-color-scheme: dark)",
        "var(--jp-layout-color0)",
        "var(--jp-ui-font-color1)",
        "var(--jp-brand-color1)",
        "@media (max-width:360px){",
        "@media (max-width:760px){",
    ):
        assert text in html, text
    styles = re.findall(r"<style>(.*?)</style>", html, re.S)
    added = styles[-1].split(".al-side-foot{", 1)[1]
    block = added.split("@media (max-width:360px){", 1)[1].split("\n}\n", 1)[0]
    assert ".bridge-grid{grid-template-columns:1fr}" in block
    assert ".al-layout{grid-template-columns:1fr}" in block
    assert ".relay-row{flex-wrap:wrap}" in block
    assert ".al-row{flex-wrap:wrap}" in block
    # The chooser and bridge styles use only JupyterLab tokens for colours, not fixed values.
    assert "black" not in added
    assert "color:#" not in added
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b", added)
    assert not re.search(r"\brgba?\(", added)


async def test_auth_page_sidebar_profile_list_scrolls_inside_the_viewport(jp_fetch):
    html = await page_html(jp_fetch)
    side = re.search(r"\.al-side\{([^}]*)\}", html)
    assert side and "max-height:calc(100vh - 56px)" in side.group(1)
    assert ".al-side>.al-home,.al-side>.al-side-foot{flex:0 0 auto}" in html
    groups = re.search(r"#groups\{([^}]*)\}", html)
    assert groups
    rule = groups.group(1)
    for prop in (
        "flex:0 1 auto",
        "min-height:0",
        "overflow-y:auto",
        "overscroll-behavior:contain",
        "scrollbar-width:thin",
        "scrollbar-color:var(--jp-ui-font-color2) var(--jp-layout-color1)",
    ):
        assert prop in rule, prop
    assert "@media (max-width:800px){.al-side{max-height:min(calc(100vh - 56px),580px)}}" in html


def test_auth_page_method_notes_are_one_short_sentence():
    from jupyterlab_vault_extension.auth import page

    whys = re.findall(r"why: '([^']*)'", page.PAGE)
    assert len(whys) == 4
    for why in whys:
        assert why.endswith(".") and why.count(".") == 1, why
        assert len(why.split()) <= 20, why
    portal = "The bookmarklet sends the portal token; auto-renew renews credentials until the portal session ends."
    assert portal in whys
    assert "access portal bearer token" not in page.PAGE
    assert "while auto-renew is on" not in page.PAGE


async def test_auth_page_inert_message_origins_ignore_unknown_senders(jp_fetch):
    html = await page_html(jp_fetch)
    assert "AWS_PORTAL_ORIGIN.test(e.origin) && e.data && e.data.portal" in html
    assert "AWS_SAML_ORIGIN.test(e.origin) && e.data && e.data.saml" in html
    assert "if (p) act(submit('portal', {payload: e.data.portal}));" in html
    assert "act(submit('saml', {saml: e.data.saml}));" in html
    assert "No access portal profile matched this bookmarklet" in html
