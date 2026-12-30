#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["playwright", "textual>=0.80", "rich>=13"]
# ///
"""
azlogin.py - self-driving Azure AD -> AWS SAML login for a federated + passwordless tenant.

Runs two ways:
  ./azlogin.py <profile> ...          via the uv shebang (auto-installs the Python deps
                                      into a cached env; uses system Chrome, no browser
                                      download). Real terminal -> Textual TUI.
  python3 azlogin.py <profile> ...    with a Python that already has playwright (+ textual
                                      for --mode tui). Non-TTY -> plain text.

Two front-ends over one login core:
  --mode tui   Textual execution screen (Duoptimum palette): per-stage progress,
               a text-input popup for the 6-digit verification code, completion banner.
               Default when run in a real terminal.
  --mode text  Plain-text stage lines + status.json; the 6-digit code / number is
               exchanged via files. Default when there is no TTY (agent-driven).

MFA methods:
  --method code   switch to "Use a verification code"; you read the 6-digit code from
                  Microsoft Authenticator (popup in tui, code_file in text).
  --method push   Azure shows a number; approve it on your phone.

Usage:
  ./azlogin.py <profile> [--method code|push] [--mode tui|text|auto]
               [--pw-file F] [--number-file F] [--code-file F] [--status-file F]

Config from ~/.aws/config profile "<profile>": azure_tenant_id, azure_app_id_uri,
azure_default_username, azure_default_role_arn, region.
"""
from __future__ import annotations

import os
import sys


def _preflight(need_tui: bool) -> None:
    """Verify third-party deps before importing them, so a miss yields a clear
    'install this' message instead of a raw ImportError."""
    import importlib.util

    def present(mod: str) -> bool:
        try:
            return importlib.util.find_spec(mod) is not None
        except Exception:
            return False

    required = {"playwright": "playwright"}
    if need_tui:
        required.update({"textual": "textual>=0.80", "rich": "rich>=13"})
    missing = [spec for mod, spec in required.items() if not present(mod)]
    if not missing:
        return
    print("azlogin.py is missing required packages:", file=sys.stderr)
    for spec in missing:
        print(f"  - {spec}", file=sys.stderr)
    print(f"\nInstall with:  pip install {' '.join(missing)}", file=sys.stderr)
    sys.exit(1)


import argparse
import base64
import configparser
import contextlib
import json
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid
import zlib

from . import HELPER_ENV, SESSION_HELPER_NAME, caller_env, load_helper, resolve_helper

AWS_ACS = "https://signin.aws.amazon.com/saml"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36")
TRANSIENT = re.compile(
    r"context was destroyed|Target closed|detached|not attached|Execution context|"
    r"Navigation|frame was detached|Cannot find context", re.I)
def default_chrome() -> str:
    """Chrome executable from AZLOGIN_CHROME, then PATH google-chrome, then the usual path."""
    return os.environ.get("AZLOGIN_CHROME") or shutil.which("google-chrome") or "/opt/google/chrome/chrome"


DEFAULT_CHROME = default_chrome()

VERSION = "2.0.0"
APP_TITLE = "Azure → AWS Login"

# Duoptimum brand palette (cyan + orange on dark blue-grey).
DUO = {
    "cyan": "#21a8e4", "cyan_bright": "#46bcf0", "cyan_deep": "#0e93cf", "cyan_dark": "#0096d1",
    "orange": "#da8230", "orange_bright": "#f0a050",
    "amber": "#e6c660", "mint": "#3fb950", "rose": "#ef4444",
    "bg_dim": "#1a1f25", "bg": "#252b32", "bg_subtle": "#2a313a",
    "surface": "#303841", "surface_hi": "#374049", "border": "#404b54",
    "text": "#c3c3c3", "text_muted": "#a5a5a5", "text_subtle": "#7d8791",
}

# ordered stage pipeline (mfa label filled from method at runtime)
STAGES = [
    ("launch", "launch browser"),
    ("signin", "load sign-in page"),
    ("user",   "submit username"),
    ("passwd", "submit password"),
    ("mfa",    "multi-factor auth"),
    ("saml",   "capture SAML assertion"),
    ("assume", "assume AWS role"),
    ("creds",  "write credentials"),
]


def now() -> str:
    return time.strftime("%H:%M:%S")


# ---- config / SAML / STS ----------------------------------------------------

def profile_sections(sections) -> dict:
    """{profile name: its section} for the section names of ~/.aws/config, as the aws command reads them.

    aws reads [default] and each header that starts with profile and splits as a shell does into two words, the last
    one of a name in the file; another section, a bare [NAME] or a header aws cannot split, counts when it reads none."""
    found = {}
    for section in sections:
        header = re.fullmatch(r"profile[ \t]+(.*?)[ \t]*", section)
        name, read = header[1] if header else section, section == "default"
        if section.startswith("profile"):
            with contextlib.suppress(ValueError):  # an open quote, or not two words
                _, name = shlex.split(section)
                read = True
        if read or name not in found:
            found[name] = section
    return found


def read_profile(profile: str) -> dict:
    cfg = configparser.ConfigParser()
    cfg.read(os.path.expanduser("~/.aws/config"))
    sect = profile_sections(cfg.sections()).get(profile)
    if sect is None:
        raise SystemExit(f"profile '{profile}' not found in ~/.aws/config")
    return dict(cfg.items(sect))


def build_login_url(tenant: str, app_id_uri: str) -> str:
    rid = uuid.uuid4()
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    xml = (
        f'<samlp:AuthnRequest xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="id{rid}" '
        f'Version="2.0" IssueInstant="{ts}" IsPassive="false" '
        f'AssertionConsumerServiceURL="{AWS_ACS}" '
        f'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">'
        f'<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">{app_id_uri}</Issuer>'
        f'<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'
        f'</samlp:NameIDPolicy></samlp:AuthnRequest>'
    )
    co = zlib.compressobj(9, zlib.DEFLATED, -15)  # raw deflate
    b64 = base64.b64encode(co.compress(xml.encode()) + co.flush()).decode()
    return f"https://login.microsoftonline.com/{tenant}/saml2?SAMLRequest={urllib.parse.quote(b64)}"


def parse_role(saml_b64: str, want_role):
    xml = base64.b64decode(saml_b64).decode("utf-8", "replace")
    pairs = re.findall(
        r"<(?:[A-Za-z0-9]+:)?AttributeValue[^>]*>\s*(arn:aws:iam[^<]*?)\s*</(?:[A-Za-z0-9]+:)?AttributeValue>",
        xml)
    if not pairs:
        raise SystemExit("no AWS Role attributes in SAML assertion")

    def split(pair):
        parts = [p.strip() for p in pair.split(",")]
        return (next((p for p in parts if ":role/" in p), None),
                next((p for p in parts if ":saml-provider/" in p), None))

    if want_role:
        for pr in pairs:
            role, principal = split(pr)
            if role == want_role:
                return role, principal
        avail = "\n  ".join(split(p)[0] or "?" for p in pairs)
        raise SystemExit(f"role {want_role} not assigned. Available:\n  {avail}")
    if len(pairs) == 1:
        return split(pairs[0])
    avail = "\n  ".join(split(p)[0] or "?" for p in pairs)
    raise SystemExit(f"multiple roles; set azure_default_role_arn to one of:\n  {avail}")


def assume_role(role, principal, saml_b64, region, log):
    """Assume the role with SAML at the longest whole-hour duration from 1 to 12 hours the role allows."""
    fd, path = tempfile.mkstemp(prefix="pcv-saml-")
    os.chmod(path, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(saml_b64)

    def attempt(dur):
        cmd = ["aws", "sts", "assume-role-with-saml", "--no-sign-request",
               "--role-arn", role, "--principal-arn", principal,
               "--saml-assertion", f"file://{path}",
               "--duration-seconds", str(dur),
               "--region", region, "--output", "json"]
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode == 0:
            return json.loads(p.stdout)["Credentials"], None
        return None, p.stderr.strip()

    try:
        creds, last = attempt(43200)
        if creds is not None:
            return creds
        if "DurationSeconds" not in last and "MaxSessionDuration" not in last:
            raise SystemExit(f"assume-role-with-saml failed: {last}")
        log("duration 43200s refused")
        best, lo, hi = None, 1, 11
        while lo <= hi:
            mid = (lo + hi) // 2
            creds, last = attempt(mid * 3600)
            if creds is not None:
                best, lo = creds, mid + 1
            elif "DurationSeconds" in last or "MaxSessionDuration" in last:
                log(f"duration {mid * 3600}s refused")
                hi = mid - 1
            else:
                raise SystemExit(f"assume-role-with-saml failed: {last}")
        if best is None:
            raise SystemExit(f"assume-role-with-saml failed: {last}")
        return best
    finally:
        os.remove(path)


def password_from_vault(service, caller):
    """Fetch a secret from the vault through the Vault client, which unlocks a locked vault
    first with a notification naming the caller. Never places the secret on argv."""
    from jupyterlab_vault_extension.vault import Vault
    from jupyterlab_vault_extension.vault.client import VaultClientError
    try:
        with caller_env("aws-authentication", caller):
            value = Vault().get(service)
    except (VaultClientError, SystemExit) as e:
        raise SystemExit(f"vault fetch failed for '{service}': {str(e).strip()[:200]}") from None
    if not value:
        raise SystemExit(f"vault returned no value for '{service}'")
    return value


def write_vault_entries(entries):
    """Write one profile's vault entries, in the {"name", "fields"} form, in one call, with the
    vault category chosen for the profile; with none chosen only a new entry gets one,
    infrastructure. The values stay in this process, never argv, a file or a log."""
    from jupyterlab_vault_extension.vault import Vault
    from jupyterlab_vault_extension.vault.client import VaultClientError
    entries = list(entries)
    entry = entries[0]["name"] if entries else "vault"
    profile = entry.split("/", 1)[-1]
    try:
        helper = load_helper(resolve_helper(HELPER_ENV, SESSION_HELPER_NAME))
        with caller_env("aws", profile):
            vault = Vault()
            for item in entries:
                helper._vault_put(vault, item["name"], item["fields"], VaultClientError)
    except VaultClientError as e:
        raise SystemExit(f"vault write failed for {entry}: vault refused: {e}") from None
    except Exception as e:  # a traceback could echo the input, which holds the secret
        raise SystemExit(f"vault write failed for {entry}: vault write failed: {type(e).__name__}") from None


def write_session_to_vault(profile, creds, extra=()):
    """Store the session in two vault entries:
    aws-session/<profile> holds the access key id, the secret access key and the expiry,
    and aws-session-token/<profile> holds the session token as its password and the
    expiry in its notes. The token stays out of notes, so `vault list --json` never
    returns it. `extra` entries, in the same {"name", "fields"} form, are written in the
    same call. The values stay in this process, never argv, a file or a log."""
    expires = creds["Expiration"]
    doc = [
        {"name": f"aws-session/{profile}",
         "fields": {"username": creds["AccessKeyId"],
                    "password": creds["SecretAccessKey"],
                    "notes": {"expires": expires}}},
        {"name": f"aws-session-token/{profile}",
         "fields": {"password": creds["SessionToken"],
                    "notes": {"expires": expires}}},
        *extra,
    ]
    write_vault_entries(doc)


def record_bridge_state(profile, role, creds):
    """Record the completed SAML session in the helper's kernel key and in the AWS login bridge page's state."""
    issued = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    helper = load_helper(resolve_helper(HELPER_ENV, SESSION_HELPER_NAME))
    if hasattr(helper, "store"):  # a custom helper can have no such key; else the helper serves the old cached keys
        helper.store(profile, json.dumps({"Version": 1, **creds}) + "\n")
    helper.note_state(profile, role=role, expires=creds["Expiration"], expires_estimated=False,
                      vault_synced=True, issued=issued)


# ---- page helpers -----------------------------------------------------------

def visible_el(page, sel):
    try:
        for h in page.query_selector_all(sel):
            if h.is_visible():
                return h
    except Exception as e:
        if not TRANSIENT.search(str(e)):
            raise
    return None


def present(page, sel):
    try:
        return page.query_selector(sel) is not None
    except Exception as e:
        if TRANSIENT.search(str(e)):
            return False
        raise


def click_by_text(page, pattern):
    sels = ("a, div[role=button], div[data-value], .tile, .table-row, "
            "input[type=button], input[type=submit], button")
    try:
        for h in page.query_selector_all(sels):
            if not h.is_visible():
                continue
            t = (h.inner_text() or "").strip()
            if t and re.search(pattern, t, re.I):
                h.click()
                return t
    except Exception as e:
        if not TRANSIENT.search(str(e)):
            raise
    return None


def read_number(page):
    try:
        el = page.query_selector("#idRichContext_DisplaySign")
        if el:
            t = el.inner_text().strip()
            if t:
                return t
        body = page.inner_text("body")
        m = (re.search(r"enter the number[^0-9]*(\d{1,3})", body, re.I)
             or re.search(r"\b(\d{2})\b", body))
        return m.group(1) if m else "(see your Authenticator app)"
    except Exception:
        return "(see your Authenticator app)"


def click_submit(page):
    for sel in ("#idSubmit_SAOTCC_Continue", "input[type=submit]", "#idSIButton9"):
        el = visible_el(page, sel)
        if el:
            el.click()
            return True
    return False


# ---- login core -------------------------------------------------------------

class Hooks:
    """Front-end callbacks. get_code blocks until a code is available (or None to cancel)."""
    def stage(self, key, state): ...          # state: active | done | fail
    def number(self, num): ...
    def get_code(self, error=None): return None
    def log(self, msg): ...
    def finish(self, result, error=None, expires=None): ...


def run_login(chrome, cfg, password, method, hooks, new_password=None) -> dict:
    from playwright.sync_api import sync_playwright

    username = cfg["azure_default_username"]
    region = cfg.get("region", "us-east-1")
    want_role = cfg.get("azure_default_role_arn")
    url = build_login_url(cfg["azure_tenant_id"], cfg["azure_app_id_uri"])
    saml = {"assertion": None}

    with sync_playwright() as pw:
        hooks.stage("launch", "active")
        browser = pw.chromium.launch(
            executable_path=chrome, headless=True,
            args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                  "--disable-blink-features=AutomationControlled"])
        context = browser.new_context(user_agent=UA, viewport={"width": 1200, "height": 900})
        context.add_init_script(
            "Object.defineProperty(navigator,'webdriver',{get:()=>undefined})")
        page = context.new_page()

        # network monitor: main-frame navigations + key auth responses -> a log file,
        # so the flow (login -> SAS/ProcessAuth -> update-password -> SAML) is visible.
        netlog = os.environ.get("AZLOGIN_NETLOG", "/tmp/azlogin-net.log")

        def _net(msg):
            try:
                with open(netlog, "a") as f:
                    f.write(f"{time.strftime('%H:%M:%S')} {msg}\n")
            except Exception:
                pass

        _net(f"=== {cfg.get('_profile')} method={method} ===")
        page.on("framenavigated", lambda fr: (
            _net(f"NAV  {fr.url[:130]}") if fr is page.main_frame else None))
        page.on("response", lambda r: (
            _net(f"RESP {r.status} {r.request.method} {r.url[:130]}")
            if re.search(r"signin\.aws\.amazon\.com|/SAS/|ProcessAuth|ChangePassword|"
                         r"login\.microsoftonline\.com/\S+/(login|kmsi|resume)", r.url) else None))
        hooks.stage("launch", "done")

        def on_saml(route):
            req = route.request
            try:
                if req.method == "POST":
                    m = re.search(r"(?:^|&)SAMLResponse=([^&]+)", req.post_data or "")
                    if m:
                        saml["assertion"] = urllib.parse.unquote_plus(m.group(1))
                route.fulfill(status=200, content_type="text/plain", body="ok")
            except Exception:
                try:
                    route.continue_()
                except Exception:
                    pass

        page.route(AWS_ACS, on_saml)

        hooks.stage("signin", "active")
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=60000)
        except Exception:
            pass
        hooks.stage("signin", "done")

        typed_user = typed_pass = False
        mfa_active = switched_picker = picked_code = False
        sent_code = number_shown = changed_pw = False
        code_error = None
        started = time.time()
        sig_prev = None
        sig_since = time.time()
        sig_logged = None

        def page_sig():
            try:
                return re.sub(r"\s+", " ", (page.inner_text("body") or ""))[:400]
            except Exception:
                return sig_prev

        while not saml["assertion"]:
            if time.time() - started > 300:
                try:
                    page.screenshot(path="/tmp/azlogin-stuck.png")
                    hooks.log(f"TIMEOUT on screen '{page.title()}' {page.url}")
                except Exception:
                    pass
                raise SystemExit("login timed out (300s); see /tmp/azlogin-stuck.png")
            try:
                # stuck detector: same screen title for >12s -> log it once
                sig = page_sig()
                if sig != sig_prev:
                    sig_prev, sig_since = sig, time.time()
                elif time.time() - sig_since > 12 and sig != sig_logged:
                    sig_logged = sig
                    try:
                        hooks.log(f"stuck ~12s on screen: '{sig}' ({page.url})")
                        page.screenshot(path="/tmp/azlogin-stuck.png")
                    except Exception:
                        pass
                if not present(page, "input[name=otc]"):
                    for esel in ("#service_exception_message", "#idDiv_SAASDS_Description",
                                 "#idDiv_SAASTO_Description", ".alert-error"):
                        el = page.query_selector(esel)
                        if el and el.is_visible():
                            raise SystemExit("Azure error: "
                                             + re.sub(r"\s+", " ", el.inner_text())[:200])

                # verification-code entry
                otc = visible_el(page, "input[name=otc]")
                if otc:
                    if not mfa_active:
                        hooks.stage("mfa", "active")
                        mfa_active = True
                    ee = None
                    for esel in ("#idSpan_SAOTCC_Error", "[role=alert]", ".error"):
                        cand = page.query_selector(esel)
                        if cand and cand.is_visible() and (cand.inner_text() or "").strip():
                            ee = cand
                            break
                    err = re.sub(r"\s+", " ", ee.inner_text()).strip() if ee else None
                    if sent_code and err:
                        hooks.log(f"code rejected: {err}")
                        sent_code = False
                        code_error = err
                    if not sent_code:
                        code = hooks.get_code(error=code_error)
                        code_error = None
                        if not code:
                            raise SystemExit("cancelled")
                        otc.fill(code)
                        click_submit(page)
                        sent_code = True
                        time.sleep(1.5)
                    else:
                        time.sleep(1.0)
                    continue

                # number-match (SAOTCAS)
                if present(page, "#idDiv_SAOTCAS_Description") or present(page, "#idRichContext_DisplaySign"):
                    if not mfa_active:
                        hooks.stage("mfa", "active")
                        mfa_active = True
                    if method == "code":
                        if not switched_picker:
                            link = visible_el(page, "#idA_PWD_SwitchToCredPicker")
                            if link:
                                link.click()
                            else:
                                click_by_text(page, r"can.?t use|different|another way|verification code")
                            switched_picker = True
                            hooks.log("switching to verification code")
                            time.sleep(1.5)
                        else:
                            time.sleep(1.0)
                        continue
                    if not number_shown:
                        num = read_number(page)
                        hooks.number(num)
                        number_shown = True
                    time.sleep(1.5)
                    continue

                # proof picker
                if method == "code" and not picked_code and (
                        present(page, "#idDiv_SAOTCS_Title") or present(page, "#idDiv_SAOTCS_Proofs")):
                    hit = click_by_text(page, r"verification code|use a code|one.?time code|OTP")
                    if hit:
                        picked_code = True
                        hooks.log(f"picked method: {hit[:40]}")
                        time.sleep(1.5)
                    else:
                        time.sleep(1.0)
                    continue

                if present(page, "#KmsiDescription"):
                    hooks.log("stay-signed-in -> yes")
                    page.click("#idSIButton9")
                    time.sleep(1.2)
                    continue

                # first-sign-in / expired: forced password change (3 password fields)
                if not changed_pw:
                    pwf = [h for h in page.query_selector_all("input[type=password]")
                           if h.is_visible()]
                    if len(pwf) >= 3:
                        if not new_password:
                            raise SystemExit("account requires a NEW password on first "
                                             "sign-in; provide it via --new-pw-file <0600 file>")
                        hooks.log("first-sign-in password update -> setting new password")
                        pwf[0].fill(password)
                        pwf[1].fill(new_password)
                        pwf[2].fill(new_password)
                        if not click_submit(page):
                            page.click("#idSIButton9")
                        changed_pw = True
                        time.sleep(2.0)
                        continue

                sw = visible_el(page, "#idA_PWD_SwitchToPassword")
                if sw:
                    hooks.log("passwordless -> use password instead")
                    sw.click()
                    time.sleep(1.2)
                    continue

                if not typed_user:
                    u = visible_el(page, "input[name=loginfmt]")
                    if u:
                        hooks.stage("user", "active")
                        u.fill(username)
                        page.click("#idSIButton9")
                        typed_user = True
                        hooks.stage("user", "done")
                        time.sleep(1.5)
                        continue

                if typed_user and not typed_pass:
                    pwd = visible_el(page, "input[name=passwd]")
                    if pwd:
                        hooks.stage("passwd", "active")
                        pwd.fill(password)
                        page.click("#idSIButton9")
                        typed_pass = True
                        hooks.stage("passwd", "done")
                        time.sleep(1.5)
                        continue

                # idle poll: tight (0.5s) so the number-match screen is caught and the
                # MFA number emitted within ~0.5s of Azure rendering it, not ~1.2s
                time.sleep(0.5)
            except SystemExit:
                raise
            except Exception as e:
                if TRANSIENT.search(str(e)):
                    time.sleep(0.8)
                    continue
                raise

        if mfa_active:
            hooks.stage("mfa", "done")
        hooks.stage("saml", "active")
        browser.close()
        hooks.stage("saml", "done")

    role, principal = parse_role(saml["assertion"], want_role)
    hooks.log(f"role {role}")
    hooks.stage("assume", "active")
    creds = assume_role(role, principal, saml["assertion"], region, hooks.log)
    hooks.stage("assume", "done")
    hooks.stage("creds", "active")
    write_session_to_vault(cfg["_profile"], creds)
    try:
        record_bridge_state(cfg["_profile"], role, creds)
    except (Exception, SystemExit) as e:
        print(f"azlogin: bridge state not updated ({type(e).__name__})", file=sys.stderr)
    hooks.stage("creds", "done")
    hooks.finish("ok", expires=str(creds["Expiration"]))
    return creds


# ---- text front-end (agent) -------------------------------------------------

class Status:
    def __init__(self, path, profile, method):
        self.path, self.profile, self.method = path, profile, method
        self.state = {k: "todo" for k, _ in STAGES}
        self.labels = dict(STAGES)
        self.labels["mfa"] = ("approve number on phone" if method == "push"
                              else "enter verification code")
        self.prompt = self.result = self.error = self.expires = None
        self.write()

    def write(self):
        doc = {"profile": self.profile, "method": self.method,
               "stages": [{"key": k, "label": self.labels[k], "state": self.state[k]}
                          for k, _ in STAGES],
               "prompt": self.prompt, "result": self.result,
               "error": self.error, "expires": self.expires, "ts": now()}
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(doc, f)
        os.replace(tmp, self.path)


class TextHooks(Hooks):
    def __init__(self, profile, method, number_file, code_file, status_file):
        self.method = method
        self.number_file = number_file
        self.code_file = code_file
        self.st = Status(status_file, profile, method)

    def stage(self, key, state):
        self.st.state[key] = "done" if state == "done" else (
            "active" if state == "active" else "fail")
        self.st.write()
        arrow = "->" if state == "active" else ("ok" if state == "done" else "!!")
        print(f"{now()}  {arrow}  {self.st.labels[key]}", flush=True)

    def number(self, num):
        # emit the number the instant it lands: number_file first, fsync'd so an external
        # watcher sees it with no buffering delay, then a single greppable marker line -
        # both before the heavier status-json write and the banner
        with open(self.number_file, "w") as f:
            f.write(num + "\n")
            f.flush()
            os.fsync(f.fileno())
        print(f"{now()}  MFA_NUMBER {num}", flush=True)
        self.st.prompt = {"type": "number", "value": num}
        self.st.write()
        print("\n" + "=" * 44, flush=True)
        print(f"  ENTER THIS NUMBER IN AUTHENTICATOR:  {num}", flush=True)
        print("=" * 44 + "\n", flush=True)

    def get_code(self, error=None):
        self.st.prompt = {"type": "code", "error": error}
        self.st.write()
        with open(self.number_file, "w") as f:
            f.write("NEED_CODE\n")
        if error:
            print(f"{now()}      code rejected: {error}", flush=True)
        print(f"{now()}      verification code required -> waiting for code file", flush=True)
        t0 = time.time()
        while time.time() - t0 < 180:
            if self.code_file and os.path.exists(self.code_file):
                code = open(self.code_file).read().strip()
                if code:
                    try:
                        os.remove(self.code_file)
                    except OSError:
                        pass
                    self.st.prompt = None
                    self.st.write()
                    print(f"{now()}      code submitted", flush=True)
                    return code
            time.sleep(1.0)
        return None

    def log(self, msg):
        print(f"{now()}      {msg}", flush=True)

    def finish(self, result, error=None, expires=None):
        self.st.result, self.st.error, self.st.expires = result, error, expires
        self.st.write()


def run_text(args, cfg, password, new_password=None):
    for f in (args.number_file, args.code_file):
        try:
            if f:
                os.remove(f)
        except OSError:
            pass
    hooks = TextHooks(args.profile, args.method, args.number_file, args.code_file, args.status_file)
    print(f"{now()} === {APP_TITLE}: {args.profile} (method={args.method}) ===", flush=True)
    try:
        creds = run_login(args.chrome, cfg, password, args.method, hooks, new_password)
        print(f"\n{now()} LOGIN_OK  expires {creds['Expiration']}", flush=True)
        return 0
    except SystemExit as e:
        hooks.finish("fail", error=str(e))
        print(f"{now()} LOGIN_FAIL {e}", flush=True)
        return 1
    except Exception as e:
        hooks.finish("fail", error=str(e))
        print(f"{now()} LOGIN_FAIL {e}", flush=True)
        return 1


# ---- tui front-end (user) ---------------------------------------------------

def run_tui(args, cfg, password, new_password=None, _build_only=False):
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, VerticalScroll
    from textual.widgets import Footer, Input, ProgressBar, Static
    from rich.text import Text

    NAME_W, STATUS_W = 26, 12
    labels = dict(STAGES)
    labels["mfa"] = ("approve number on phone" if args.method == "push"
                     else "enter verification code")

    class StageRow(Horizontal):
        def __init__(self, key, label):
            super().__init__(id=f"row-{key}", classes="stage-row queued")
            self.key, self.label_text = key, label

        def compose(self) -> ComposeResult:
            yield Static(self.label_text, classes="st-name")
            yield Static(Text("queued", style=DUO["text_subtle"]), classes="st-status")
            yield ProgressBar(total=1, show_eta=False, show_percentage=False, id="bar")

        def set(self, cls, status_text, color, pulse=False, complete=False):
            self.remove_class("queued", "running", "done", "fail")
            self.add_class(cls)
            self.query_one(".st-status", Static).update(Text(status_text, style=color))
            bar = self.query_one("#bar", ProgressBar)
            if pulse:
                bar.update(total=None)
            elif complete:
                bar.update(total=1, progress=1)
            else:
                bar.update(total=1, progress=0)

    class LoginApp(App):
        CSS = f"""
        Screen {{ background: {DUO['bg_dim']}; layers: base overlay; align: center middle; }}
{HEADER_CSS}
        #rows {{ height: 1fr; padding: 1 2; background: {DUO['bg']}; }}
        .stage-row {{ height: 1; }}
        .st-name {{ width: {NAME_W}; }}
        .st-status {{ width: {STATUS_W}; }}
        .stage-row.queued .st-name {{ color: {DUO['text_subtle']}; }}
        .stage-row.running .st-name {{ color: {DUO['cyan']}; text-style: bold; }}
        .stage-row.done .st-name {{ color: {DUO['mint']}; }}
        .stage-row.fail .st-name {{ color: {DUO['rose']}; }}

        ProgressBar {{ width: 1fr; height: 1; }}
        Bar {{ width: 1fr; }}
        Bar > .bar--bar {{ color: {DUO['cyan']}; background: {DUO['surface']}; }}
        Bar > .bar--indeterminate {{ color: {DUO['orange']}; background: {DUO['surface']}; }}
        Bar > .bar--complete {{ color: {DUO['mint']}; background: {DUO['surface']}; }}
        .stage-row.fail Bar > .bar--indeterminate {{ color: {DUO['rose']}; }}
        .stage-row.fail Bar > .bar--bar {{ color: {DUO['rose']}; }}

        #code-box, #banner-box {{
            layer: overlay; display: none;
            width: auto; height: auto; padding: 1 3;
            background: {DUO['bg_subtle']}; border: heavy {DUO['cyan']};
        }}
        #code-box.-show, #banner-box.-show {{ display: block; }}
        #code-title {{ color: {DUO['cyan_bright']}; text-style: bold; }}
        #code-hint {{ color: {DUO['text_subtle']}; }}
        #code-err {{ color: {DUO['rose']}; }}
        #code-input {{
            width: 24; margin-top: 1;
            background: {DUO['surface']}; border: tall {DUO['border']};
        }}
        #code-input:focus {{ border: tall {DUO['cyan']}; }}
        #banner-box {{ text-align: center; }}
        Footer {{ background: {DUO['bg_subtle']}; color: {DUO['text_muted']}; }}
        """
        ENABLE_COMMAND_PALETTE = False  # no Ctrl+P palette
        BINDINGS = [
            Binding("escape", "quit", "Exit", priority=True),
            Binding("ctrl+c", "quit", "Exit", show=False),
            Binding("enter", "submit_code", "Submit", show=False, priority=True),
        ]

        def __init__(self):
            super().__init__()
            self.rows = {}
            self.finished = False
            self.result = None
            self.error = None
            self.expires = None
            self.start = 0.0
            self._code_evt = threading.Event()
            self._code_value = None
            self._popup_open = False

        def compose(self) -> ComposeResult:
            with Horizontal(id="app-header"):
                yield Static(
                    f"{APP_TITLE}   [{DUO['text_muted']}]{args.profile} · "
                    f"method: {args.method}[/]", id="hdr-title")
                yield Static(f"v{VERSION}", id="hdr-version")
            with VerticalScroll(id="rows"):
                for key, _ in STAGES:
                    row = StageRow(key, labels[key])
                    self.rows[key] = row
                    yield row
            with Static(id="code-box"):
                yield Static("Verification code", id="code-title")
                yield Static("read the 6-digit code from Microsoft Authenticator",
                             id="code-hint")
                yield Static("", id="code-err")
                yield Input(placeholder="______", max_length=6,
                            restrict=r"[0-9]*", id="code-input")
            yield Static(id="banner-box")
            yield Footer()

        def on_mount(self):
            self.title = "Azure → AWS Login"
            self.start = time.monotonic()
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()

        # worker thread
        def _worker(self):
            hooks = _TuiHooks(self)
            try:
                run_login(args.chrome, cfg, password, args.method, hooks, new_password)
                self.call_from_thread(self._banner, "ok", None,
                                      self.expires)
            except SystemExit as e:
                self.call_from_thread(self._banner, "fail", str(e), None)
            except Exception as e:
                self.call_from_thread(self._banner, "fail", str(e), None)

        # UI-thread callbacks (invoked via call_from_thread)
        def ui_stage(self, key, state):
            row = self.rows[key]
            if state == "active":
                row.set("running", "working", DUO["cyan"], pulse=True)
                row.scroll_visible()
            elif state == "done":
                row.set("done", "done", DUO["mint"], complete=True)
            else:
                row.set("fail", "failed", DUO["rose"])

        def ui_number(self, num):
            self.rows["mfa"].query_one(".st-status", Static).update(
                Text(f"approve {num}", style=DUO["orange"]))

        def ui_set_expires(self, exp):
            self.expires = exp

        def show_code_popup(self, error):
            self._popup_open = True
            self.query_one("#code-err", Static).update(
                Text(f"rejected: {error}", style=DUO["rose"]) if error else Text(""))
            inp = self.query_one("#code-input", Input)
            inp.value = ""
            self.query_one("#code-box", Static).add_class("-show")
            inp.focus()

        def action_submit_code(self):
            if not self._popup_open:
                return
            inp = self.query_one("#code-input", Input)
            code = inp.value.strip()
            if len(code) != 6 or not code.isdigit():
                self.query_one("#code-err", Static).update(
                    Text("enter exactly 6 digits", style=DUO["rose"]))
                return
            self._popup_open = False
            self.query_one("#code-box", Static).remove_class("-show")
            self.set_focus(None)
            self._code_value = code
            self._code_evt.set()

        def _banner(self, result, error, expires):
            self.finished = True
            self.result, self.error, self.expires = result, error, expires
            elapsed = time.monotonic() - self.start
            mm, ss = divmod(int(elapsed), 60)
            if result == "ok":
                color = DUO["mint"]
                lines = [f"[bold {color}]Login complete[/]", "",
                         f"[{DUO['text_muted']}]profile[/] [{DUO['cyan']}]{args.profile}[/]",
                         f"[{DUO['text_muted']}]expires[/] [{DUO['cyan']}]{expires}[/]",
                         f"[{DUO['text_muted']}]elapsed[/] [{DUO['cyan']}]{mm:02d}:{ss:02d}[/]",
                         "", f"[{DUO['text_subtle']}]press any key to close[/]"]
            else:
                color = DUO["rose"]
                lines = [f"[bold {color}]Login failed[/]", "",
                         f"[{DUO['rose']}]{error}[/]",
                         "", f"[{DUO['text_subtle']}]press any key to close[/]"]
            box = self.query_one("#banner-box", Static)
            box.update(Text.from_markup("\n".join(lines)))
            box.styles.border = ("heavy", color)
            box.add_class("-show")

        def on_key(self, event):
            if self.finished:
                self.exit()

    class _TuiHooks(Hooks):
        def __init__(self, app):
            self.app = app

        def stage(self, key, state):
            self.app.call_from_thread(self.app.ui_stage, key, state)

        def number(self, num):
            self.app.call_from_thread(self.app.ui_number, num)

        def get_code(self, error=None):
            self.app._code_evt.clear()
            self.app.call_from_thread(self.app.show_code_popup, error)
            self.app._code_evt.wait()
            return self.app._code_value

        def log(self, msg):
            pass

        def finish(self, result, error=None, expires=None):
            if expires:
                self.app.call_from_thread(self.app.ui_set_expires, expires)

    app = LoginApp()
    if _build_only:
        return app
    app.run()
    if app.result == "ok":
        print(f"Login complete for {args.profile} · expires {app.expires}")
        return 0
    print(f"Login failed: {app.error or 'cancelled'}", file=sys.stderr)
    return 1


HEADER_CSS = f"""
        #app-header {{ height: 1; background: {DUO['bg_subtle']}; }}
        #hdr-title {{ width: 1fr; padding: 0 2; color: {DUO['cyan_bright']}; text-style: bold; }}
        #hdr-version {{ width: auto; padding: 0 2; color: {DUO['text_subtle']}; }}
"""


# ---- entry ------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Self-driving Azure AD -> AWS SAML login")
    ap.add_argument("profile")
    ap.add_argument("--method", choices=["push", "code"], default="push")
    ap.add_argument("--mode", choices=["auto", "tui", "text"], default="auto")
    ap.add_argument("--chrome", default=default_chrome())
    ap.add_argument("--vault", default=None,
                    help="vault entry to read the password from (asks for the passkey if the "
                         "vault is locked). Overrides --pw-file. "
                         "Profile key 'azure_vault_service' sets a default.")
    ap.add_argument("--pw-file", default=None,
                    help="file with the account password (0600). Falls back to $AZLOGIN_PASSWORD.")
    ap.add_argument("--new-pw-file", default=None,
                    help="file with a NEW password (0600) for a forced first-sign-in/expired "
                         "change. Falls back to $AZLOGIN_NEW_PASSWORD.")
    ap.add_argument("--number-file", default="/tmp/azlogin-number.txt")
    ap.add_argument("--code-file", default="/tmp/azlogin-code.txt")
    ap.add_argument("--status-file", default="/tmp/azlogin-status.json")
    args = ap.parse_args()

    mode = args.mode
    if mode == "auto":
        mode = "tui" if (sys.stdout.isatty() and sys.stdin.isatty()) else "text"
    _preflight(need_tui=(mode == "tui"))

    cfg = read_profile(args.profile)
    cfg["_profile"] = args.profile

    # password source: vault (default when configured) -> pw-file -> env. Never on argv.
    vault_service = args.vault or cfg.get("azure_vault_service")
    password = None
    if vault_service:
        password = password_from_vault(vault_service, cfg["_profile"])
    elif args.pw_file and os.path.exists(args.pw_file):
        password = open(args.pw_file).read().strip()
    elif os.environ.get("AZLOGIN_PASSWORD"):
        password = os.environ["AZLOGIN_PASSWORD"]
    if not password:
        raise SystemExit("no password: set profile 'azure_vault_service', or pass "
                         "--vault <service> / --pw-file <0600 file>, or set $AZLOGIN_PASSWORD")

    new_password = None
    if args.new_pw_file and os.path.exists(args.new_pw_file):
        new_password = open(args.new_pw_file).read().strip()
    elif os.environ.get("AZLOGIN_NEW_PASSWORD"):
        new_password = os.environ["AZLOGIN_NEW_PASSWORD"]

    if mode == "tui":
        return run_tui(args, cfg, password, new_password)
    return run_text(args, cfg, password, new_password)


if __name__ == "__main__":
    sys.exit(main())
