"""AWS Authentication Bridge core: profiles, sign-in, credential cache and renewal.

Profiles live in ~/.aws/config; sessions, portal tokens and refresh bundles live in the
passkey vault. Page assets live in page.py. Last sign-in per profile:
~/.cache/aws-authentication/aws-login-bridge-state.json.
"""
import configparser
import contextlib
import contextvars
import fcntl
import functools
import json
import logging
import logging.handlers
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone

from . import (
    HELPER_ENV, SCRIPTS_DIR, SESSION_CP_ENV, SESSION_HELPER_NAME, VAULT_CP_ENV,
    VAULT_HELPER_NAME, _one_line, caller_env, load_helper,
    resolve_helper as _resolve_helper,
)
from . import azlogin as az


def resolve_helper(env_name, name):
    """Helper path: env override, existing ~/.aws copy, then the bundled skill script; a stale
    installed session helper is refreshed from the bundled script or skipped."""
    return _resolve_helper(env_name, name, skip_stale=True)


def session_helper():
    return resolve_helper(HELPER_ENV, SESSION_HELPER_NAME)


def session_cp():
    return resolve_helper(SESSION_CP_ENV, SESSION_HELPER_NAME)


def vault_cp():
    return resolve_helper(VAULT_CP_ENV, VAULT_HELPER_NAME)


HELPER = session_helper()
helper = load_helper(HELPER)


# Bridge metadata, cache and logs: ~/.cache/aws-authentication by default, overridable with
# AWS_LOGIN_BRIDGE_DATA_DIR for tests. While legacy data exists under ~/.aws and
# ~/.local/state/aws-login-bridge and no new state file exists, those legacy paths are used in
# place; the explicit `migrate` command moves them.
DATA_DIR_ENV = "AWS_LOGIN_BRIDGE_DATA_DIR"
DATA_DIR_NAME = "aws-authentication"
STATE_FILE_NAME = "aws-login-bridge-state.json"
STATE_LOCK_FILE_NAME = "aws-login-bridge-state.lock"


def _data_dir():
    return os.environ.get(DATA_DIR_ENV) or os.path.expanduser(
        os.path.join("~", ".cache", DATA_DIR_NAME))


STATE = os.path.join(_data_dir(), STATE_FILE_NAME)  # profile -> last sign-in
STATE_LOCK = os.path.join(_data_dir(), STATE_LOCK_FILE_NAME)
LEGACY_ACTIVE = False
UNLOCK_WAIT = 300  # an unlock request waits 5 minutes, then renewal uses the cached token
# Start so that the unlock wait ends before the helper's own threshold: an aws call is served
# from the helper's cache and never waits on the locked vault.
AHEAD = helper.RENEW + UNLOCK_WAIT + 120
# Caches, each only for a profile whose Token cache switch is on. Portal tokens (token, SSO region)
# and SAML STS session credentials persist in the bridge cache file; static -> {"AccessKeyId",
# "SecretAccessKey"} from the vault entry stays memory-only and is never written to disk.
TOKENS = {}
SESSIONS = {}
STATIC_KEYS = {}
RENEWAL = {}  # profile -> {"state": "unlock", "until"} | {"state": "locked"} | {"state": "failed", "error"}
ASKED = {}  # profile -> the expiry an unlock request was sent for: one request per credential period
WAITING = set()  # profiles whose unlock request is open; another renewal of the profile can clear ASKED meanwhile
PENDING = {}  # profile -> SSO OIDC device login state; holds secrets in memory only, never logged
# The bridge's own persistent daily log: ~/.cache/aws-authentication/bridge.log by default,
# overridable with AWS_LOGIN_BRIDGE_LOG_DIR for tests. Rotation at UTC midnight keeps 5 days.
LOG_DIR_ENV = "AWS_LOGIN_BRIDGE_LOG_DIR"
LOG_FILE_NAME = "bridge.log"
LOG_BACKUP_COUNT = 5
# Temporary cached secrets: dir 0700, file 0600, atomic replacement, overridable for tests.
CACHE_FILE_ENV = "AWS_LOGIN_BRIDGE_CACHE_FILE"
CACHE_FILE_NAME = "cache.json"
# Usage counters: only these fixed names and numbers reach the file, and nothing sends it anywhere.
USAGE_FILE_NAME = "usage.json"
USAGE_DAYS = 30
USAGE_MAX_BYTES = 256 * 1024
USAGE_SURFACES = ("web", "cli", "background")
USAGE_ACTIONS = (
    "page", "token", "saml", "portal", "settings", "config", "configure", "remove", "rename", "renew", "group-colour",
    "portal-device-start", "portal-device-cancel", "portal-device-disable",
    "profiles", "candidates", "set", "cache", "sign-in", "logs", "migrate", "auto-renew-status", "auto-renew-on",
    "auto-renew-off", "auto-renew-enable", "auto-renew-disable", "auto-renew-now")
USAGE_RESULTS = ("ok", "vault-locked", "session-ended", "network", "config", "invalid", "other")
COUNTED = {}  # profile -> (day, result) of the last background renewal: a repeated failure counts once per day


def _legacy_dir():
    return os.path.expanduser(os.path.join("~", ".local", "state", "aws-login-bridge"))


def _log_dir():
    return os.environ.get(LOG_DIR_ENV) or (_legacy_dir() if LEGACY_ACTIVE else _data_dir())


def _log_path():
    return os.path.join(_log_dir(), LOG_FILE_NAME)


def _cache_file():
    return os.environ.get(CACHE_FILE_ENV) or os.path.join(
        _legacy_dir() if LEGACY_ACTIVE else _data_dir(), CACHE_FILE_NAME)


def _regular_file(path):
    return os.path.isfile(path) and not os.path.islink(path)


def _legacy_files_present():
    aws_dir = os.path.expanduser(os.path.join("~", ".aws"))
    if any(_regular_file(os.path.join(aws_dir, name))
           for name in (STATE_FILE_NAME, STATE_LOCK_FILE_NAME)):
        return True
    try:
        with os.scandir(_legacy_dir()) as it:
            return any(entry.is_file(follow_symlinks=False) for entry in it)
    except OSError:
        return False


def _select_state_location():
    """Use legacy paths in place while legacy data exists and no new state file exists."""
    global STATE, STATE_LOCK, LEGACY_ACTIVE
    legacy = False
    if not os.environ.get(DATA_DIR_ENV):
        new_state = os.path.join(_data_dir(), STATE_FILE_NAME)
        legacy = not os.path.lexists(new_state) and _legacy_files_present()
    if legacy:
        aws_dir = os.path.expanduser(os.path.join("~", ".aws"))
        STATE = os.path.join(aws_dir, STATE_FILE_NAME)
        STATE_LOCK = os.path.join(aws_dir, STATE_LOCK_FILE_NAME)
    else:
        STATE = os.path.join(_data_dir(), STATE_FILE_NAME)
        STATE_LOCK = os.path.join(_data_dir(), STATE_LOCK_FILE_NAME)
    LEGACY_ACTIVE = legacy
    selector = getattr(helper, "_select_state_location", None)
    if callable(selector):
        selector()
    else:
        helper.STATE = STATE
        helper.STATE_LOCK = STATE_LOCK
        helper.LEGACY_ACTIVE = LEGACY_ACTIVE


_select_state_location()


class _UTCLogFormatter(logging.Formatter):
    def formatTime(self, record, datefmt=None):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created))


class _SecureTimedRotatingFileHandler(logging.handlers.TimedRotatingFileHandler):
    def _open(self):
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.chmod(self.baseFilename, 0o600)
        return os.fdopen(fd, "a", encoding=getattr(self, "encoding", None) or "utf-8")


_LOG = None
_LOG_LOCK = threading.Lock()


def _bridge_logger():
    global _LOG
    with _LOG_LOCK:
        if _LOG is not None:
            return _LOG
        logger = logging.getLogger("aws_login_bridge")
        for old in list(logger.handlers):
            logger.removeHandler(old)
            with contextlib.suppress(Exception):
                old.close()
        logger.propagate = False
        logger.setLevel(logging.INFO)
        try:
            directory = _log_dir()
            os.makedirs(directory, mode=0o700, exist_ok=True)
            os.chmod(directory, 0o700)
            handler = _SecureTimedRotatingFileHandler(
                _log_path(), when="midnight", interval=1, backupCount=LOG_BACKUP_COUNT,
                encoding="utf-8", utc=True)
            handler.suffix = "%Y-%m-%d"
            handler.setFormatter(_UTCLogFormatter("%(asctime)s %(levelname)s %(message)s"))
            logger.addHandler(handler)
        except Exception:
            logger.addHandler(logging.NullHandler())
        _LOG = logger
        return _LOG


def log_line(level, message):
    """Write one timestamped line to the rotating bridge log; never raise."""
    with contextlib.suppress(Exception):
        _bridge_logger().log(level, message)
# Access keys dialog text: in the shell export, PowerShell $Env:, Windows SET, credentials-file
# and individual-value forms each value follows its name within a few characters. The page
# hands these patterns to the portal bookmarklet, so both sides read the text the same way.
PORTAL_RE = {
    "aws_access_key_id": r"aws[ _]access[ _]key[ _]id[\s\S]{0,40}?(?<![A-Za-z0-9/+])(A[SK]IA[A-Z0-9]{12,124})(?![A-Za-z0-9/+=])",
    "aws_secret_access_key": r"aws[ _]secret[ _]access[ _]key[\s\S]{0,40}?(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
    "aws_session_token": r"aws[ _]session[ _]token[\s\S]{0,40}?(?<![A-Za-z0-9/+])([A-Za-z0-9/+=]{100,})(?![A-Za-z0-9/+=])",
    "account_id": r"(?<!\d)(\d{12})(?!\d)",
}
PORTAL_URL = re.compile(r"https://([a-z0-9-]+\.awsapps\.com|[a-z0-9-]+\.portal\.[a-z0-9-]+\.app\.aws)/")
# Standard AWS regions offered by the page's Region combobox; sorted and deduplicated.
AWS_REGIONS = tuple(sorted({
    "af-south-1", "ap-east-1", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
    "ap-south-1", "ap-south-2", "ap-southeast-1", "ap-southeast-2", "ap-southeast-3",
    "ap-southeast-4", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7", "ca-central-1",
    "ca-west-1", "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2",
    "eu-west-1", "eu-west-2", "eu-west-3", "il-central-1", "me-central-1", "me-south-1",
    "mx-central-1", "sa-east-1", "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "us-gov-east-1", "us-gov-west-1", "cn-north-1", "cn-northwest-1",
}))
REGION_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
# The page's authentication method catalog and the default per profile kind.
METHODS = ("saml-passkey", "saml-azlogin", "portal-token", "static-vault")
DEFAULT_METHOD = {"saml": "saml-passkey", "portal": "portal-token", "static": "static-vault"}
GROUP_COLOURS = ("rose", "peach", "lemon", "mint", "sky", "lavender")
GROUP_COLOUR_KEY = "__group_colours__"
PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _aws_portal_host(host):
    return host.endswith(".awsapps.com") or bool(
        re.fullmatch(r"[a-z0-9-]+\.portal\.[a-z0-9-]+\.app\.aws", host))


def canonical_portal_url(value):
    """Canonical start URL: query and fragment stripped; an AWS access portal /start path becomes /start/ with a lowercase host."""
    if not isinstance(value, str):
        return ""
    try:
        u = urllib.parse.urlsplit(value.strip())
        host = (u.hostname or "").lower()
        scheme = u.scheme.lower()
        if scheme not in ("http", "https") or not host:
            return ""
        port = u.port
    except ValueError:
        return ""
    path = u.path or ""
    if _aws_portal_host(host):
        netloc = host + (f":{port}" if port else "")
        if path == "/start" or path.startswith("/start/"):
            return f"{scheme}://{netloc}/start/"
        return f"{scheme}://{netloc}{path}"
    return urllib.parse.urlunsplit((scheme, u.netloc, path, "", ""))


def _access_portal_start(url):
    """Canonical start URL when url is an AWS access portal /start URL, else the empty string."""
    canon = canonical_portal_url(url)
    if not canon:
        return ""
    u = urllib.parse.urlsplit(canon)
    return canon if _aws_portal_host((u.hostname or "").lower()) and u.path == "/start/" else ""


def _portal_payload_url(url):
    """The bookmarklet's access portal start_url in canonical form, else the empty string."""
    canon = canonical_portal_url(url) if isinstance(url, str) else ""
    return canon if canon and PORTAL_URL.match(canon) else ""


def _ensure_dir(directory, mode=0o700):
    """Create a missing directory with owner-only permissions; leave an existing one unchanged."""
    if not directory or os.path.isdir(directory):
        return
    os.makedirs(directory, mode=mode, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(directory, mode)


def _ensure_parent_dir(path, mode=0o700):
    _ensure_dir(os.path.dirname(os.path.abspath(path)), mode)


def _legacy_move(src, dest):
    """Move one legacy file into the data dir; return a warning when both paths exist."""
    if os.path.islink(src) or not os.path.isfile(src):
        return ""
    if os.path.lexists(dest):
        return f"legacy migration left {src} in place: {dest} exists"
    try:
        os.replace(src, dest)
    except OSError:
        try:
            shutil.move(src, dest)
        except OSError as e:
            return f"legacy migration could not move {src}: {type(e).__name__}"
    with contextlib.suppress(OSError):
        os.chmod(dest, 0o600)
    return ""


def migrate_legacy_data():
    """Move legacy state, lock, cache and logs into the data directory.

    Called only by the explicit `migrate` command. An explicit AWS_LOGIN_BRIDGE_DATA_DIR skips
    migration, so a data dir override never touches legacy paths under HOME;
    AWS_LOGIN_BRIDGE_LOG_DIR and AWS_LOGIN_BRIDGE_CACHE_FILE skip their own category and leave
    it at the override. Returns the number of files moved.
    """
    if os.environ.get(DATA_DIR_ENV):
        _select_state_location()
        return 0
    data_dir = _data_dir()
    home = os.path.expanduser("~")
    aws_dir = os.path.join(home, ".aws")
    legacy_dir = os.path.join(home, ".local", "state", "aws-login-bridge")
    skip_cache = bool(os.environ.get(CACHE_FILE_ENV))
    skip_logs = bool(os.environ.get(LOG_DIR_ENV))
    jobs = []
    for name in (STATE_FILE_NAME, STATE_LOCK_FILE_NAME, USAGE_FILE_NAME, USAGE_FILE_NAME + ".lock"):
        src = os.path.join(aws_dir, name)
        if _regular_file(src):
            jobs.append((src, os.path.join(data_dir, name)))
    if os.path.isdir(legacy_dir) and not (skip_cache and skip_logs):
        try:
            with os.scandir(legacy_dir) as it:
                entries = sorted(it, key=lambda entry: entry.name)
        except OSError:
            entries = []
        for entry in entries:
            if not entry.is_file(follow_symlinks=False):
                continue
            if entry.name == CACHE_FILE_NAME:
                if skip_cache:
                    continue
            elif skip_logs:
                continue
            jobs.append((entry.path, os.path.join(data_dir, entry.name)))
    warnings = []
    moved = 0
    if jobs:
        try:
            _ensure_dir(data_dir)
            with contextlib.suppress(OSError):
                os.chmod(data_dir, 0o700)
        except OSError as e:
            _select_state_location()
            log_line(logging.WARNING, f'legacy migration could not create the data directory {data_dir}: {e.strerror or type(e).__name__}')
            raise _CliFail(f'could not create the data directory {data_dir}: {e.strerror or type(e).__name__}') from None
        for src, dest in jobs:
            warning = _legacy_move(src, dest)
            if warning:
                warnings.append(warning)
            elif not os.path.lexists(src):
                moved += 1
    _select_state_location()
    for warning in warnings:
        log_line(logging.WARNING, warning)
    return moved


@contextlib.contextmanager
def _state_lock(path=None):
    """Serialize check-and-write state transitions with the credential helper; path names another lock file."""
    path = path or STATE_LOCK
    _ensure_parent_dir(path)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


_PROFILE_LOCKS = {}


def _profile_lock(call):
    """Run one of these calls for a profile at a time, so rename() waits until an open answer is stored.
    Take it before _state_lock(), never inside it, and never hold it around _request_unlock()."""
    @functools.wraps(call)
    def run(profile, *args):
        with _PROFILE_LOCKS.setdefault(str(profile), threading.RLock()):  # a request can send an unhashable value
            return call(profile, *args)
    return run


def read_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _refresh_disabled(profile):
    """Whether the bridge state records auto-renew off or its bundle queued for deletion."""
    state = read_state()
    entry = state.get(profile) if isinstance(state, dict) else None
    return isinstance(entry, dict) and (entry.get("refresh_token") is False
                                        or entry.get("refresh_delete_pending") is True
                                        or entry.get("auto_renew") is False)


def _write_state(state):
    """Replace the state file atomically, keeping its mode or creating it 0600."""
    _replace_keeping_mode(STATE, json.dumps(state, indent=2))


def save_state(profile, entry):
    state = read_state()
    if not isinstance(state, dict):
        state = {}
    state[profile] = entry
    _write_state(state)


def _sso_start_url(cfg, section):
    """The sso_session's sso_start_url when the section names one, else the section's own sso_start_url."""
    sess = cfg.get(section, "sso_session", fallback="")
    if sess:
        target = "sso-session " + sess
        if cfg.has_section(target):
            url = cfg.get(target, "sso_start_url", fallback="")
            if url:
                return url
    return cfg.get(section, "sso_start_url", fallback="")


def profiles():
    """Config sections auto-included by their bridge keys, or added through the bridge and not excluded."""
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read(os.path.expanduser("~/.aws/config"))
    state = read_state()
    out = []
    expired_names, stale_names = [], set()
    for name, s in az.profile_sections(cfg.sections()).items():
        last = state.get(name, {})
        if last.get("excluded") is True:
            continue
        added = last.get("added") is True
        added_method = last.get("method") if last.get("method") in METHODS else None
        if cfg.has_option(s, "azure_tenant_id") or (
                added and not cfg.has_option(s, "portal_account_id")
                and added_method not in ("portal-token", "static-vault")):
            arn = cfg.get(s, "azure_default_role_arn", fallback="")
            kind = {"kind": "saml", "account": arn.split(":")[4] if arn.count(":") >= 5 else "",
                    "role": arn.rsplit("/", 1)[-1] if arn else "", "refresh_token": False}
        elif cfg.has_option(s, "portal_account_id") or (added and added_method == "portal-token"):
            if cfg.has_option(s, "portal_account_id"):
                account = cfg.get(s, "portal_account_id")
                role = cfg.get(s, "portal_role_name", fallback="")
            else:
                account = cfg.get(s, "sso_account_id", fallback="")
                role = cfg.get(s, "sso_role_name", fallback="")
            portal_url = canonical_portal_url(
                last.get("start_url") or cfg.get(s, "portal_start_url", fallback="")
                or _sso_start_url(cfg, s))
            # token: the vault holds the portal token, so the helper renews the role credentials
            kind = {"kind": "portal", "account": account, "role": role, "start_url": portal_url,
                    "token": bool(last.get("token")), "refresh_token": bool(last.get("refresh_token"))}
        elif added and added_method == "static-vault":
            kind = {"kind": "static", "account": "", "role": "", "refresh_token": False}
        else:
            continue
        expired = _expired(last)
        if expired:
            expired_names.append(name)
        elif _session_creds_stale(SESSIONS.get(name), last.get("expires")):
            stale_names.add(name)
        if kind["kind"] == "portal":
            vault_synced = bool(last.get("token"))
        elif kind["kind"] == "saml":
            vault_synced = bool(last.get("vault_synced") or last.get("expires"))
        else:
            vault_synced = bool(last.get("vault_synced"))
        if expired:
            vault_synced = False
        cached = (name in TOKENS or (name in SESSIONS and name not in stale_names)
                  or name in STATIC_KEYS)
        kind.update({"cache_token": bool(last.get("cache_token")),
                     "token_cached": (not expired) and cached, "vault_synced": vault_synced})
        method = last.get("method") if last.get("method") in METHODS else DEFAULT_METHOD[kind["kind"]]
        # auto-renew works only for a portal profile using the portal-token method
        eligible = kind["kind"] == "portal" and method == "portal-token"
        stored_auto = last.get("auto_renew")
        auto_renew = ((stored_auto if isinstance(stored_auto, bool) else bool(last.get("token")))
                      if eligible else False)
        renewing = eligible and auto_renew and bool(last.get("token"))
        if kind["kind"] == "portal":
            renews = ("renews from the stored refresh token"
                      if kind["refresh_token"] else "renews from the portal session")
            kind.update({"renews": renews if renewing else None,
                         "renews_at": shift(last.get("expires"), -AHEAD) if renewing else None,
                         "renewal": RENEWAL.get(name) if renewing else None})
        else:
            kind.update({"renews": None, "renews_at": None, "renewal": None})
        # the session start for the page's bar; when issued is missing, assume one hour
        try:
            configured_link = clean_setup_link(last.get("setup_link", ""))
        except ValueError:
            configured_link = ""
        try:
            group = clean_group(last.get("group", ""))
        except ValueError:
            group = ""
        try:
            vault_category = clean_vault_category(last.get("vault_category", ""))
        except ValueError:
            vault_category = ""
        if kind["kind"] == "saml":
            tenant = cfg.get(s, "azure_tenant_id", fallback="")
            try:
                default_link = az.build_login_url(tenant, cfg.get(s, "azure_app_id_uri", fallback="")) if tenant else ""
            except (Exception, SystemExit):
                default_link = ""
        elif kind["kind"] == "portal":
            default_link = kind["start_url"]
        else:
            default_link = ""
        out.append({"name": name, **kind, "region": cfg.get(s, "region", fallback=""),
                    "expires": _normalized_expires(last.get("expires")), "expires_estimated": last.get("expires_estimated", False),
                    "issued": _normalized_expires(last.get("issued")) or shift(last.get("expires"), -3600),
                    "method": method, "setup_link": configured_link or default_link,
                    "setup_link_set": bool(configured_link), "auto_renew": auto_renew, "group": group,
                    "vault_category": vault_category, "start_url": kind.get("start_url") or ""})
    if expired_names or stale_names:
        _drop_cached(expired_names, stale_names)
    return out


def _credential_process_static(cp):
    """(uses aws-credential-vault, vault service argument) for a credential_process value."""
    tokens = cp.split()
    if not tokens or os.path.basename(tokens[0]) != "aws-credential-vault":
        return False, ""
    return True, tokens[-1] if len(tokens) > 1 else ""


def config_candidates():
    """Every ~/.aws/config profile not active in the bridge, with safe form prefill fields."""
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read(os.path.expanduser("~/.aws/config"))
    active = {p["name"] for p in profiles()}
    out = []
    for name, s in az.profile_sections(cfg.sections()).items():
        low = s.lower()
        if low == "sso-session" or low.startswith("sso-session ") or low == "services" or low.startswith("services "):
            continue
        if name in active:
            continue
        get = lambda key: cfg.get(s, key, fallback="")
        cp = get("credential_process")
        is_static, vault_service = _credential_process_static(cp)
        if cfg.has_option(s, "azure_tenant_id"):
            hint = "saml-passkey"
        elif cfg.has_option(s, "portal_account_id"):
            hint = "portal-token"
        elif is_static:
            hint = "static-vault"
        else:
            hint = ""
        out.append({
            "name": name, "method_hint": hint, "region": get("region"),
            "azure_tenant_id": get("azure_tenant_id"), "azure_app_id_uri": get("azure_app_id_uri"),
            "azure_default_username": get("azure_default_username"), "azure_vault_service": get("azure_vault_service"),
            "azure_default_role_arn": get("azure_default_role_arn"),
            "portal_account_id": get("portal_account_id"), "portal_role_name": get("portal_role_name"),
            "portal_start_url": canonical_portal_url(get("portal_start_url")),
            "sso_account_id": get("sso_account_id"),
            "sso_role_name": get("sso_role_name"), "sso_start_url": canonical_portal_url(_sso_start_url(cfg, s)),
            "vault_service": vault_service, "credential_process": cp})
    return out


def clean_setup_link(link):
    """The setup link text, trimmed; empty resets to the default; http(s) URLs only."""
    if not isinstance(link, str):
        raise ValueError("setup_link must be a string")
    return _http_url(link, "setup_link")


def clean_group(value):
    """The profile group text, trimmed with internal whitespace collapsed; empty is refused."""
    if not isinstance(value, str):
        raise ValueError("group must be a string")
    if any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value):
        raise ValueError("group must not contain control characters")
    group = " ".join(value.split())
    if not group:
        raise ValueError("group is required")
    if len(group) > 64:
        raise ValueError("group is too long")
    return group


def clean_vault_category(value):
    """The vault category text, trimmed; empty means none is chosen."""
    if not isinstance(value, str):
        raise ValueError("vault category must be a string")
    if any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value):
        raise ValueError("vault category must not contain control characters")
    category = value.strip()
    if len(category) > 64:
        raise ValueError("vault category is too long")
    return category


def _known_vault_category(profile, category, known_profiles):
    """The category in its existing spelling: of the vault, then of another profile, then infrastructure, else as typed.
    The vault can answer late, so a caller asks before it reads the state that it writes back."""
    if not category:
        return category
    known = (vault_categories(profile)
             + [p["vault_category"] for p in known_profiles if p["name"] != profile]
             + ["infrastructure"])
    return next((c for c in known if c.lower() == category.lower()), category)


def _set_vault_category(entry, category):
    """Put the chosen category in the state entry of a profile; another one is queued for its vault entries."""
    if category == entry.get("vault_category", ""):
        return
    entry.pop("vault_category", None)
    entry.pop("vault_category_pending", None)
    if category:
        entry.update(vault_category=category, vault_category_pending=True)


def clean_group_key(value):
    """A group key for colour overrides: trimmed, internal whitespace collapsed and lowercased."""
    key = clean_group(value).lower()
    if len(key) > 64:
        raise ValueError("group is too long")
    return key


def _group_colours(state):
    """The stored per-group colour overrides, keeping only clean keys and known scheme ids."""
    raw = state.get(GROUP_COLOUR_KEY) if isinstance(state, dict) else None
    out = {}
    if isinstance(raw, dict):
        for key, colour in raw.items():
            if not isinstance(colour, str) or colour not in GROUP_COLOURS:
                continue
            try:
                clean = clean_group_key(key)
            except ValueError:
                continue
            out[clean] = colour
    return out


def group_colours():
    """The valid per-group colour overrides stored in the bridge state."""
    return {"colours": _group_colours(read_state())}


def group_colour(group, colour):
    """Set or clear one group's colour override under the reserved state key, keeping other state and mode."""
    key = clean_group_key(group)
    clear = colour is None or colour == "" or colour == "default"
    if not clear and (not isinstance(colour, str) or colour not in GROUP_COLOURS):
        raise ValueError(f"unknown colour {colour!r}")
    with _state_lock():
        state = read_state()
        if not isinstance(state, dict):
            state = {}
        colours = _group_colours(state)
        if clear:
            colours.pop(key, None)
        else:
            colours[key] = colour
        if colours:
            state[GROUP_COLOUR_KEY] = colours
        else:
            state.pop(GROUP_COLOUR_KEY, None)
        _write_state(state)
    return {"group": key, "colour": colours.get(key), "colours": colours}


def clean_region(value, allow_empty=False):
    """The profile AWS region, trimmed; 1-64 letters, digits or hyphens; empty only clears for static-vault."""
    if not isinstance(value, str):
        raise ValueError("region must be a string")
    if "\n" in value or "\r" in value or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value):
        raise ValueError("region must be one line without control characters")
    region = value.strip()
    if not region:
        if allow_empty:
            return ""
        raise ValueError("region is required")
    if not REGION_RE.fullmatch(region):
        raise ValueError("region must be 1-64 characters of letters, digits and hyphens")
    return region


_UNSET = object()


def config(profile, method, setup_link, auto_renew=_UNSET, group=_UNSET, region=_UNSET,
           cache_token=_UNSET, config_fields=_UNSET, vault_category=_UNSET):
    """Save a bridge profile's method, link, auto-renew, group, region, cache switch, method fields and vault category, keeping other state."""
    ps = profiles()
    current = next((p for p in ps if p["name"] == profile), None)
    if current is None:
        raise ValueError(f"profile {profile!r} is not a bridge profile")
    if method not in METHODS:
        raise ValueError(f"unknown authentication method {method!r}")
    link = clean_setup_link(setup_link)
    if auto_renew is not _UNSET and not isinstance(auto_renew, bool):
        raise ValueError("auto_renew must be a boolean")
    if cache_token is not _UNSET and not isinstance(cache_token, bool):
        raise ValueError("cache_token must be a boolean")
    config_updates = []
    if region is not _UNSET:
        cleaned_region = clean_region(region, allow_empty=(method == "static-vault"))
        config_updates.append(("region", cleaned_region or None))
    state_fields = {"method": method, "setup_link": link}
    portal_start = _access_portal_start(link) if current["kind"] == "portal" and link else ""
    if portal_start:
        config_updates.append(("portal_start_url", portal_start))
        state_fields["start_url"] = portal_start
    if config_fields is not _UNSET:
        if not isinstance(config_fields, dict):
            raise ValueError("profile fields must be a JSON object")
        for key in CONFIG_FIELDS:
            if key not in config_fields or key == "region":
                continue
            value = config_fields[key]
            if key in ("azure_tenant_id", "azure_app_id_uri", "azure_default_role_arn",
                       "azure_default_username", "azure_vault_service"):
                if current["kind"] != "saml":
                    raise ValueError(f"{key} applies only to SAML profiles")
                if key in ("azure_tenant_id", "azure_app_id_uri", "azure_default_role_arn"):
                    update = _text(config_fields, key, required=True)
                else:
                    update = _text(config_fields, key) or None
                config_updates.append((key, update))
            elif key in ("portal_account_id", "portal_role_name", "portal_start_url"):
                if current["kind"] != "portal":
                    raise ValueError(f"{key} applies only to portal profiles")
                if key == "portal_account_id":
                    update = _portal_account_text(config_fields)
                elif key == "portal_role_name":
                    update = _text(config_fields, key, required=True)
                else:
                    raw = _http_url(config_fields.get(key), "portal_start_url", required=True)
                    update = canonical_portal_url(raw)
                    if not update:
                        raise ValueError("portal_start_url must be an http or https URL")
                    state_fields["start_url"] = update
                config_updates.append((key, update))
            elif key == "vault_service":
                if current["kind"] != "static":
                    raise ValueError("vault_service applies only to static-vault profiles")
                service = _text(config_fields, key) or profile
                config_updates.append(("credential_process", f"{vault_cp()} {service}"))
    if group is not _UNSET:
        state_fields["group"] = clean_group(group)
    if vault_category is not _UNSET:
        vault_category = clean_vault_category(vault_category)
    eligible = current["kind"] == "portal" and method == "portal-token"
    if not eligible:
        auto_renew = False
    elif auto_renew is _UNSET:
        auto_renew = current["auto_renew"]
    state_fields["auto_renew"] = auto_renew
    if cache_token is not _UNSET:
        state_fields["cache_token"] = cache_token
    if config_updates or (current["kind"] == "saml" and _config_has_profile(profile)):
        _update_config_section(os.path.expanduser("~/.aws/config"), profile, config_updates, ())
    helper.note_state(profile, **state_fields)
    if vault_category not in (_UNSET, current["vault_category"]):
        vault_category = _known_vault_category(profile, vault_category, ps)
        with _state_lock():  # move_vault_entries() clears the flag of the move under the same lock
            state = read_state()
            entry = state[profile]
            _set_vault_category(entry, vault_category)
            _write_state(state)
    else:
        state = read_state()
        entry = state.get(profile) if isinstance(state, dict) else None
    if isinstance(entry, dict) and entry.get("vault_category_pending"):
        move_vault_entries(profile)
    if not auto_renew and current["kind"] == "portal" and isinstance(entry, dict) and entry.get("refresh_token"):
        portal_device_disable(profile)
    if cache_token is False:
        uncache_profile(profile)
    if cache_token is True:
        try:
            if vault_unlocked():
                fill_cache(profile)
        except (Exception, SystemExit):
            pass
    return next(p for p in profiles() if p["name"] == profile)


def _replace_keeping_mode(path, text, default_mode=0o600):
    """Replace path's contents through a temp file in the same directory, keeping its mode."""
    _ensure_parent_dir(path)
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        mode = default_mode
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix="." + os.path.basename(path) + ".")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _text(body, key, required=False):
    value = body.get(key)
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    value = value.strip()
    if "\n" in value or "\r" in value:
        raise ValueError(f"{key} must be one line")
    if required and not value:
        raise ValueError(f"{key} is required")
    return value


def _portal_account_text(body):
    value = body.get("portal_account_id")
    if isinstance(value, bool) or value is None:
        raise ValueError("portal_account_id must be a 12-digit account id")
    if isinstance(value, int):
        text = str(value)
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise ValueError("portal_account_id must be a 12-digit account id")
    if not re.fullmatch(r"\d{12}", text):
        raise ValueError("portal_account_id must be a 12-digit account id")
    return text


def _http_url(value, field, required=False):
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    value = value.strip()
    if "\n" in value or "\r" in value:
        raise ValueError(f"{field} must be one line")
    if not value:
        if required:
            raise ValueError(f"{field} is required")
        return ""
    if len(value) > 2048:
        raise ValueError(f"{field} is too long")
    u = urllib.parse.urlsplit(value)
    if u.scheme not in ("http", "https") or not u.netloc:
        raise ValueError(f"{field} must be an http or https URL")
    return value


def _section_headers(lines):
    """([(index, section name)] of the header lines, {index of a value line: index of its key}) as configparser finds
    them: a line indented deeper than the key above it is part of that key's value."""
    headers, inside, key, indent = [], {}, None, 0
    for i, line in enumerate(lines):
        text = line.strip()
        depth = len(line) - len(line.lstrip())
        if not text or text[0] in "#;":
            continue
        if key is not None and depth > indent:
            inside[i] = key
            continue
        header, indent = configparser.ConfigParser.SECTCRE.match(text), depth
        key = None if header else i
        if header:
            headers.append((i, header["header"]))
    return headers, inside


def _profile_section(lines, name):
    """(index of the header line, index after the last line, section name, value lines of _section_headers()) of
    profile name's section, or None."""
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read_file(lines)
    section = az.profile_sections(cfg.sections()).get(name)
    if section is None:
        return None
    headers, inside = _section_headers(lines)
    at = next(n for n, (_, found) in enumerate(headers) if found == section)
    return headers[at][0], headers[at + 1][0] if at + 1 < len(headers) else len(lines), section, inside


def _update_config_section(path, profile, updates, drop_prefixes):
    """Update one profile section in place; append missing keys or a new section; keep comments and mode."""
    try:
        with open(path) as f:
            lines = f.readlines()
    except FileNotFoundError:
        lines = []
    found = _profile_section(lines, profile)
    values = {k.lower(): (k, v) for k, v in updates}
    if found is None:
        block = [f"[profile {profile}]\n"] + [f"{k} = {v}\n" for k, v in updates if v is not None]
        if lines:
            if not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            if lines[-1].strip():
                lines.append("\n")
        lines.extend(block)
    else:
        start, end, _, inside = found
        def indent_of(line):
            return line[:len(line) - len(line.lstrip())]

        body, seen, gone = [lines[start]], set(), set()
        indent = indent_of(lines[end]) if end < len(lines) else ""  # for a new key in a section without keys
        for i, line in enumerate(lines[start + 1:end], start + 1):
            if inside.get(i) in gone:  # a value line goes with its key
                continue
            if i not in inside and line.strip() and line.lstrip()[0] not in "#;":
                indent = indent_of(line)
            m = None if i in inside else re.match(r"^\s*([A-Za-z0-9_.-]+)\s*[=:]", line)
            if m:
                key = m.group(1).lower()
                if key in ("azure_default_duration_hours", "azure_default_remember_me") or any(
                        key.startswith(prefix) for prefix in drop_prefixes):
                    gone.add(i)
                    continue
                if key in values:
                    k, v = values[key]
                    seen.add(key)
                    gone.add(i)
                    if v is not None:
                        body.append(f"{indent}{k} = {v}\n")
                    continue
            body.append(line)
        if not body[-1].endswith("\n"):
            body[-1] += "\n"
        for k, v in updates:
            if k.lower() not in seen and v is not None:
                body.append(f"{indent}{k} = {v}\n")
        lines = lines[:start] + body + lines[end:]
    _replace_keeping_mode(path, "".join(lines))


def _check_profile_name(field, name):
    """Refuse a new profile name that is malformed or that configparser reads as its section of default values."""
    if not isinstance(name, str) or not PROFILE_RE.fullmatch(name):
        raise ValueError(f"{field} must be 1-64 characters of letters, digits, _ . - and start with a letter or digit")
    if name == configparser.DEFAULTSECT:
        raise ValueError("DEFAULT is the section of default values in ~/.aws/config, not a profile name")


def configure(body):
    """Add or update an AWS config profile and its bridge state; validates everything before writing."""
    if not isinstance(body, dict):
        raise ValueError("configuration must be a JSON object")
    profile = body.get("profile")
    _check_profile_name("profile", profile)
    ps = profiles()
    if profile in [p["name"] for p in ps]:
        raise ValueError(f"profile {profile!r} is already an active bridge profile")
    method = body.get("method")
    if method not in METHODS:
        raise ValueError(f"unknown authentication method {method!r}")
    for prefix, owner, label in (("azure_", "saml-", "SAML"), ("portal_", "portal-", "portal"), ("vault_", "static-", "static-vault")):
        for key in CONFIG_FIELDS:  # a field of another method is refused with the message config() gives
            if key.startswith(prefix) and body.get(key) not in (None, "") and not method.startswith(owner):
                raise ValueError(f"{key} applies only to {label} profiles")
    link = clean_setup_link(body.get("setup_link", ""))
    group = clean_group(body.get("group", ""))
    vault_category = clean_vault_category(body["vault_category"]) if "vault_category" in body else _UNSET
    if "auto_renew" in body:
        raw_auto = body["auto_renew"]
        if not isinstance(raw_auto, bool):
            raise ValueError("auto_renew must be a boolean")
        auto_renew = raw_auto if method == "portal-token" else False
    else:
        auto_renew = method == "portal-token"
    cache_token = _UNSET
    if "cache_token" in body:
        if not isinstance(body["cache_token"], bool):
            raise ValueError("cache_token must be a boolean")
        cache_token = body["cache_token"]
    if method in ("saml-passkey", "saml-azlogin"):
        azlogin = method == "saml-azlogin"
        tenant = _text(body, "azure_tenant_id", required=True)
        app = _text(body, "azure_app_id_uri", required=True)
        username = _text(body, "azure_default_username", required=azlogin)
        vault_service = _text(body, "azure_vault_service", required=azlogin)
        role_arn = _text(body, "azure_default_role_arn", required=True)
        region = clean_region(body.get("region", ""))
        updates = [("azure_tenant_id", tenant), ("azure_app_id_uri", app)]
        if username:
            updates.append(("azure_default_username", username))
        if vault_service:
            updates.append(("azure_vault_service", vault_service))
        updates.append(("azure_default_role_arn", role_arn))
        updates += [("region", region), ("credential_process", f"{session_cp()} {profile}")]
        drop_prefixes = ("portal_", "sso_")
    elif method == "portal-token":
        account = _portal_account_text(body)
        role = _text(body, "portal_role_name", required=True)
        raw_start = _http_url(body.get("portal_start_url"), "portal_start_url")
        start_url = canonical_portal_url(raw_start) if raw_start else ""
        if not start_url and link:
            start_url = _access_portal_start(link)
        if not start_url:
            raise ValueError("portal_start_url is required")
        if not link and raw_start:
            link = clean_setup_link(raw_start)
        region = clean_region(body.get("region", ""))
        updates = [("region", region), ("portal_account_id", account), ("portal_role_name", role),
                   ("portal_start_url", start_url), ("credential_process", f"{session_cp()} {profile}")]
        drop_prefixes = ("azure_", "sso_")
    else:  # static-vault
        vault_service = _text(body, "vault_service") or profile
        region = clean_region(body.get("region", ""), allow_empty=True)
        updates = [("region", region)] if region else []
        updates.append(("credential_process", f"{vault_cp()} {vault_service}"))
        drop_prefixes = ("azure_", "portal_", "sso_")
    if vault_category is not _UNSET:
        vault_category = _known_vault_category(profile, vault_category, ps)
    state = read_state()
    if not isinstance(state, dict):
        state = {}
    old = state.get(profile) if isinstance(state.get(profile), dict) else {}
    entry = {k: v for k, v in old.items() if k != "excluded"}
    entry.update(added=True, method=method, setup_link=link, auto_renew=auto_renew, group=group)
    if cache_token is not _UNSET:
        entry["cache_token"] = cache_token
    if vault_category is not _UNSET:
        _set_vault_category(entry, vault_category)
    state[profile] = entry
    config_path = os.path.expanduser("~/.aws/config")
    _update_config_section(config_path, profile, updates, drop_prefixes)
    _write_state(state)
    if entry.get("vault_category_pending"):
        move_vault_entries(profile)
    return next(p for p in profiles() if p["name"] == profile)


def remove(profile):
    """Exclude a bridge profile from the bridge; its ~/.aws/config section and vault entries stay untouched."""
    if not isinstance(profile, str) or profile not in [p["name"] for p in profiles()]:
        raise ValueError(f"profile {profile!r} is not a bridge profile")
    PENDING.pop(profile, None)
    with _state_lock():  # the background pass writes the state at the same time
        state = read_state()
        state[profile] = {"excluded": True}
        _write_state(state)
    uncache_profile(profile)
    RENEWAL.pop(profile, None)
    ASKED.pop(profile, None)
    return {"removed": profile}


VAULT_SESSION_ENTRIES = ("aws-session", "aws-session-token", "aws-sso-token", "aws-sso-refresh")


def _config_has_profile(name):
    """Whether ~/.aws/config has a profile section named name, active in the bridge or not."""
    try:
        with open(os.path.expanduser("~/.aws/config")) as f:
            lines = f.readlines()
    except FileNotFoundError:
        return False
    return _profile_section(lines, name) is not None


def _rename_config_section(path, old, new):
    """Rename one profile's section header and session credential_process argument; keep every other byte and the mode."""
    with open(path) as f:
        lines = f.readlines()
    found = _profile_section(lines, old)
    if found is None:
        raise ValueError(f"profile {old!r} has no section in ~/.aws/config")
    start, body_end, section, inside = found
    # group 1 is the first word as a shell splits it; [default] is the only header without one that aws reads
    header = re.fullmatch(r"""(profile(?:[^ \t"'\\]|\\.|"(?:\\.|[^"\\])*"|'[^']*')*[ \t]+).*?([ \t]*)""",
                          "profile default" if section == "default" else section)
    lines[start] = lines[start].replace(section, header[1] + new + header[2] if header else new, 1)
    cp = session_cp()
    for i in range(start + 1, body_end):
        if i in inside:
            continue
        line = lines[i].rstrip("\r\n")
        m = re.match(r"^(\s*credential_process\s*[=:]\s*)(\S+)(\s+)(\S+)(\s*)$", line, re.I)
        if m and m.group(4) == old and (m.group(2) == cp
                                        or os.path.basename(m.group(2)) == SESSION_HELPER_NAME):
            lines[i] = m.group(1) + m.group(2) + m.group(3) + new + m.group(5) + lines[i][len(line):]
    _replace_keeping_mode(path, "".join(lines))


def _rename_vault_entry(name, new_name):
    """Rename one vault entry; request() never asks for an unlock."""
    from jupyterlab_vault_extension.vault.client import request
    request("POST", "rename", {"name": name, "new_name": new_name})


def _names_in_vault():
    """The names of all vault entries, none when no vault is set up; request() never asks for an unlock."""
    from jupyterlab_vault_extension.vault.client import VaultClientError, request
    try:
        return {e["name"] for e in request("GET", "entries")["entries"]}
    except VaultClientError as e:
        if e.code == "no-vault":
            return set()
        raise _rename_refusal(e) from None


def _rename_refusal(error):
    """The ValueError for a rename that an answer of the vault ends."""
    if error.code == "locked":
        return ValueError("the vault is locked, so the profile keeps its name; "
                          "unlock the vault, then rename the profile again")
    return ValueError(f"the vault gave an error, so the profile keeps its name: {error}")


def rename_vault_entries(old, new, names, moved):
    """Rename the session entries of old that are in names, the entries of the vault, and add each one to moved.
    An entry that already has the new name belongs to no profile: it is left over, and it is deleted."""
    from jupyterlab_vault_extension.vault.client import VaultClientError, request
    try:
        for family in VAULT_SESSION_ENTRIES:
            former, entry = f"{family}/{old}", f"{family}/{new}"
            if entry in names:
                request("POST", "delete", {"name": entry})
            if former in names:
                moved.append((entry, former))  # before the call: one without an answer can have renamed the entry
                _rename_vault_entry(former, entry)
    except VaultClientError as e:
        raise _rename_refusal(e) from None


def _move_vault_entries_back(moved):
    """Give each entry of moved its former name; the names of the entries that the vault did not rename."""
    failed = []
    for entry, former in moved:
        try:
            _rename_vault_entry(entry, former)
        except Exception as e:
            if getattr(e, "code", None) != "entry-not-found":  # not found: the entry still has its former name
                failed.append(entry)
    return failed


def _vault_entry_names(profile):
    """The names of the vault entries that hold the secrets of a profile in ~/.aws/config."""
    names = [f"{family}/{profile}" for family in VAULT_SESSION_ENTRIES]
    is_static, service = _credential_process_static(az.read_profile(profile).get("credential_process", ""))
    return names + [f"aws/{service}"] if is_static else names


def move_vault_entries(profile):
    """Give the profile's existing vault entries its chosen category when that move is queued. A locked or
    failing vault leaves it queued for the next pass; request() never asks for an unlock, as Vault() would."""
    with _state_lock():
        entry = read_state().get(profile)
        if not (isinstance(entry, dict) and entry.get("vault_category_pending") is True):
            return
        try:
            from jupyterlab_vault_extension.vault.client import VaultClientError, request
            for name in _vault_entry_names(profile):
                try:
                    request("PATCH", "entries", {"name": name, "fields": {"category": entry["vault_category"]}})
                except VaultClientError as e:
                    if e.code != "entry-not-found":
                        raise
        except (Exception, SystemExit):
            return
        helper.note_state(profile, vault_category_pending=False)


def _vault_category_names(entries, own=()):
    """Sorted non-empty categories of the vault entries, without the entries named in own."""
    return sorted({e["category"] for e in entries if e["category"] and e["name"] not in own})


def vault_categories(profile=None):
    """The category names of the vault, without the entries of profile when one is given; none while the vault is
    locked or fails; request() never asks for an unlock."""
    try:
        from jupyterlab_vault_extension.vault.client import request
        own = _vault_entry_names(profile) if profile and _config_has_profile(profile) else ()
        return _vault_category_names(request("GET", "entries")["entries"], own)
    except (Exception, SystemExit):
        return []


def _delete_kernel_key(profile):
    """Delete the key that the session helper reads before the vault; a custom helper can have no such key."""
    if hasattr(helper, "keyctl"):
        key = helper.keyctl("search", "@u", "user", helper.DESC + profile)
        if key:
            helper.keyctl("unlink", key.strip(), "@u")


def _check_rename(profile, name):
    """The profile as GET /profiles shows it and the names of the vault entries; ValueError when it cannot get name."""
    current = next((p for p in profiles() if p["name"] == profile), None) if isinstance(profile, str) else None
    if current is None:
        raise ValueError(f"profile {profile!r} is not a bridge profile")
    _check_profile_name("name", name)
    if name != profile and (_config_has_profile(name) or name in read_state()):
        raise ValueError(f"profile {name!r} already exists in ~/.aws/config or the bridge state")
    # static keys have no session entries
    return current, set() if name == profile or current["kind"] == "static" else _names_in_vault()


def rename(profile, name):
    """Rename a bridge profile, its ~/.aws/config section, bridge state and session vault entries to name; keep other
    bytes and modes. A locked or failing vault refuses the rename at once, and everything keeps the former name."""
    _check_rename(profile, name)  # before the locks: a sign-in holds them while it waits for the unlock
    return _rename(profile, name)


@_profile_lock
@_state_lock()  # move_vault_entries() needs the state and the vault entries under one name
def _rename(profile, name):
    current, names = _check_rename(profile, name)  # again: the sign-in that held the locks can have changed them
    if name == profile:
        return current
    moved = []
    config_path = os.path.expanduser("~/.aws/config")
    with open(config_path, newline="") as f:
        written = {config_path: f.read()}  # former text of each written file, restored when a later write fails
    _rename_config_section(config_path, profile, name)
    try:
        state = read_state()
        if profile in state:
            with open(STATE, newline="") as f:
                state_text = f.read()
            state = {name if key == profile else key: value for key, value in state.items()}
            _write_state(state)
            written[STATE] = state_text
        rename_vault_entries(profile, name, names, moved)
        uncache_profile(profile, required=True)
    except Exception as e:
        failed = _move_vault_entries_back(moved)
        # without this instruction: a rename before the entries have their former names deletes them
        reason = str(e).removesuffix("; unlock the vault, then rename the profile again")
        for path, text in written.items():
            try:
                _replace_keeping_mode(path, text)
            except Exception as back:
                raise ValueError(f"the rename could not be completed ({reason}); profile {profile!r} is already {name!r} in "
                                 f"{path}, which could not be restored ({back})") from None
        if failed:
            raise ValueError(f"the rename could not be completed ({reason}); profile {profile!r} keeps its name, but these "
                             f"vault entries can have the new one: {', '.join(failed)}; first give them their "
                             f"former names, which end with '/{profile}', in the vault, and only after that rename the "
                             "profile again") from None
        raise
    RENEWAL.pop(profile, None)
    ASKED.pop(profile, None)
    PENDING.pop(profile, None)
    for each in (profile, name):  # else a profile with this name gets the credentials of another one
        _delete_kernel_key(each)
    return next(p for p in profiles() if p["name"] == name)


def now_iso(seconds=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def shift(when, seconds):
    """ISO text `when` moved by seconds; None when unreadable."""
    try:
        t = datetime.fromisoformat(when)
    except (TypeError, ValueError):
        return None
    t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    return (t + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def saml_names():
    return [p["name"] for p in profiles() if p["kind"] == "saml"]


@_profile_lock
def login(profile, saml):
    if profile not in saml_names():
        raise ValueError(f"profile {profile} has no Azure SAML settings")
    cfg = az.read_profile(profile)
    saml = "".join(saml.split())
    if "%" in saml:  # copied URL-encoded
        saml = urllib.parse.unquote(saml)
    role, principal = az.parse_role(saml, cfg.get("azure_default_role_arn"))
    creds = az.assume_role(role, principal, saml, cfg.get("region", "us-east-1"), print)
    az.write_session_to_vault(profile, creds)
    helper.store(profile, json.dumps({"Version": 1, **creds}) + "\n")  # else the helper serves the old cached keys
    helper.note_state(profile, role=role, expires=creds["Expiration"], issued=now_iso(), vault_synced=True)
    if _cache_allowed(profile, "saml") and all(creds.get(k) for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")):
        cache_session(profile, {k: creds.get(k) for k in ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")})
    return {"profile": profile, "role": role, "expires": creds["Expiration"]}


def parse_portal(payload):
    """The three credential values and the start URL, from the portal bookmarklet's payload
    (an object, or its JSON text in a paste) or from Access keys dialog text in any form."""
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            pass
    # the payload's keys are the credentials-file names, so the dialog patterns read its JSON too
    text = json.dumps(payload) if isinstance(payload, dict) else str(payload)
    found = {}
    for key in ("aws_access_key_id", "aws_secret_access_key", "aws_session_token"):
        m = re.search(PORTAL_RE[key], text, re.I)
        if not m:
            raise ValueError(f"no {key} in the credentials; open Access keys on the access portal first")
        found[key] = m.group(1)
    url = payload.get("start_url") if isinstance(payload, dict) else None
    found["start_url"] = _portal_payload_url(url) or None
    return found


def aws(creds, region, *args):
    """Run an aws command signed with the captured credentials only; return its JSON."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    env.update(AWS_ACCESS_KEY_ID=creds["aws_access_key_id"], AWS_SECRET_ACCESS_KEY=creds["aws_secret_access_key"],
               AWS_SESSION_TOKEN=creds["aws_session_token"])
    p = subprocess.run(["aws", *args, "--region", region, "--output", "json"],
                       env=env, capture_output=True, text=True)
    if p.returncode:
        # an AccessDenied text names the assumed-role ARN, whose session name is the user's e-mail
        raise ValueError(re.sub(r"arn:aws:sts::\d+:assumed-role/([^/\s]+)/\S+", r"role \1", p.stderr.strip())[:300])
    return json.loads(p.stdout)


def check_role(creds, region, profile, cfg):
    """The role name of the credentials; refused unless they are the profile's account and role."""
    who = aws(creds, region, "sts", "get-caller-identity")
    role = who["Arn"].split("/")[1] if ":assumed-role/" in who["Arn"] else ""
    want = f"AWSReservedSSO_{cfg.get('portal_role_name', '')}_"
    if who["Account"] != cfg["portal_account_id"] or not role.startswith(want):
        raise ValueError(f"credentials of account {who['Account']}, role {role or 'none'}; "
                         f"{profile} takes account {cfg['portal_account_id']}, role {want}*")
    return role


@_profile_lock
def portal_login(profile, payload):
    cfg = az.read_profile(profile)
    if "portal_account_id" not in cfg:
        raise ValueError(f"profile {profile} has no portal_account_id")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            pass
    region = cfg.get("region", "us-east-1")
    last = read_state().get(profile, {})
    now = datetime.now(timezone.utc)
    if isinstance(payload, dict) and payload.get("token"):
        try:
            return portal_token_login(profile, cfg, region, payload, last, now)
        except ValueError:
            if not payload.get("aws_access_key_id"):  # the bookmarklet also sends the Access keys
                raise
    creds = parse_portal(payload)
    role = check_role(creds, region, profile, cfg)
    # the dialog shows no expiry and the duration is set in AWS; estimate a bar end only
    expires = (now + timedelta(hours=1)).isoformat(timespec="seconds")
    c = {"Version": 1, "AccessKeyId": creds["aws_access_key_id"], "SecretAccessKey": creds["aws_secret_access_key"],
         "SessionToken": creds["aws_session_token"], "Expiration": expires}
    az.write_session_to_vault(profile, c)
    helper.store(profile, json.dumps(c) + "\n")  # else the helper serves the old cached keys
    fresh = read_state().get(profile, {})
    save_state(profile, {**fresh, "role": role, "expires": expires, "expires_estimated": True, "issued": now_iso(),
                         "start_url": creds["start_url"] or canonical_portal_url(fresh.get("start_url") or "") or None})
    return {"profile": profile, "role": role, "expires": expires, "expires_estimated": True}


def portal_token_login(profile, cfg, region, payload, last, now):
    """Role credentials for the portal token, checked, then the token and the credentials in the vault."""
    token, sso_region = payload["token"], payload.get("sso_region")
    try:
        c = helper.role_credentials(token, sso_region, cfg["portal_account_id"], cfg.get("portal_role_name", ""))
    except urllib.error.HTTPError as e:
        raise ValueError(f"the access portal refused the portal session (HTTP {e.code}); "
                         "sign in to the access portal again and click the bookmark") from None
    except OSError as e:
        raise ValueError(f"no answer from the access portal in {sso_region} ({type(e).__name__})") from None
    role = check_role({"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                       "aws_session_token": c["SessionToken"]}, region, profile, cfg)
    url = payload.get("start_url")
    start_url = (_portal_payload_url(url) or canonical_portal_url(last.get("start_url") or "")
                 or last.get("start_url"))
    obtained = now.isoformat(timespec="seconds")
    az.write_session_to_vault(profile, c, extra=[
        {"name": f"aws-sso-token/{profile}",
         "fields": {"password": token,
                    "notes": {"obtained": obtained, "sso_region": sso_region, "start_url": start_url}}}])
    helper.store(profile, json.dumps(c) + "\n")  # else the helper serves the old cached keys
    fresh = read_state().get(profile, {})
    save_state(profile, {**fresh, "role": role, "expires": c["Expiration"], "expires_estimated": False, "token": True,
                         "issued": obtained,
                         "token_obtained": obtained, "sso_region": sso_region, "start_url": start_url})
    RENEWAL.pop(profile, None)
    ASKED.pop(profile, None)
    if _cache_allowed(profile, "portal-token"):
        cache_token(profile, token, sso_region)
    return {"profile": profile, "role": role, "expires": c["Expiration"], "token": True}


def vault_unlocked():
    """Whether the vault is unlocked; a status read never waits and raises no notification."""
    try:
        from jupyterlab_vault_extension.vault.client import request
        return bool(request("GET", "status")["unlocked"])
    except (Exception, SystemExit):
        return False


def _unlock_vault(profile):
    """Raise the unlock notification for profile and wait UNLOCK_WAIT for it; True when the vault opens.
    A notification that another request raised is shared until its own, shorter wait ends. When nobody answered
    it, the time that is left gets a new one while the page still shows the renewal, so not after a removal, a
    finished renewal or Auto-renew off. Any other end is final."""
    from jupyterlab_vault_extension.vault import Vault
    end = time.monotonic() + UNLOCK_WAIT
    while (left := end - time.monotonic()) >= 1:  # the page names the end in whole seconds
        try:
            with caller_env("aws", profile):
                Vault(timeout=left).unlock()
            return True
        except (Exception, SystemExit) as e:
            # The client gives a refusal the same code, so its line is the only difference (client._unanswered).
            if " - nobody answered within " not in str(e) or not _active_profile(profile)["renewal"]:
                break
    return False


def cached_secret_payload(profile):
    """Cached temporary secret material from bridge memory, or ValueError saying how to cache it."""
    current = next((p for p in profiles() if p["name"] == profile), None)
    if current is None:
        raise ValueError(f"profile {profile!r} is not a bridge profile; add it and sign in through the AWS login bridge")
    if profile in TOKENS:
        entry = TOKENS[profile]
        token, sso_region = entry if isinstance(entry, (tuple, list)) and len(entry) == 2 else (None, None)
        if not (isinstance(token, str) and token and isinstance(sso_region, str) and sso_region):
            raise ValueError(f"cached token for profile {profile!r} is incomplete; sign in with the portal bookmarklet with its Token cache on")
        return {"profile": profile, "kind": "portal-token", "token": token,
                "sso_region": sso_region, "expires": current.get("expires")}
    if profile in SESSIONS:
        if _drop_stale_session(profile, current.get("expires")):
            raise ValueError(f"profile {profile!r} has no cached secret in bridge memory; enable its Token cache and sign in or unlock the vault")
        creds = SESSIONS[profile] if isinstance(SESSIONS[profile], dict) else {}
        if not all(isinstance(creds.get(k), str) and creds.get(k)
                   for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")):
            raise ValueError(f"cached session for profile {profile!r} is incomplete; sign in again with its Token cache on")
        return {"profile": profile, "kind": "saml", "credentials": {
            "Version": 1, "AccessKeyId": creds["AccessKeyId"], "SecretAccessKey": creds["SecretAccessKey"],
            "SessionToken": creds["SessionToken"], "Expiration": creds.get("Expiration")}}
    if profile in STATIC_KEYS:
        key = STATIC_KEYS[profile] if isinstance(STATIC_KEYS[profile], dict) else {}
        if not all(isinstance(key.get(k), str) and key.get(k) for k in ("AccessKeyId", "SecretAccessKey")):
            raise ValueError(f"cached static key for profile {profile!r} is incomplete; unlock the passkey vault with its Token cache on")
        return {"profile": profile, "kind": "static", "credentials": {
            "Version": 1, "AccessKeyId": key["AccessKeyId"], "SecretAccessKey": key["SecretAccessKey"]}}
    raise ValueError(f"profile {profile!r} has no cached secret in bridge memory; enable its Token cache and sign in or unlock the vault")


def token_cached(profile):
    """Whether bridge memory holds cached temporary credentials for the profile; expired ones drop theirs."""
    if profile not in TOKENS and profile not in SESSIONS and profile not in STATIC_KEYS:
        return False
    last = read_state().get(profile, {})
    if _expired(last):
        _expire_profile_caches(profile)
        return False
    _drop_stale_session(profile, last.get("expires"))
    return profile in TOKENS or profile in SESSIONS or profile in STATIC_KEYS


_CACHE_LOCK = threading.RLock()


def _persisted_cache():
    """Only temporary caches go to disk: portal token and SAML session credentials; never static keys."""
    data = {}
    for profile, entry in list(TOKENS.items()):
        if (isinstance(entry, (tuple, list)) and len(entry) == 2
                and all(isinstance(v, str) and v for v in entry)):
            data[profile] = {"kind": "portal-token", "token": entry[0], "sso_region": entry[1]}
    keys = ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")
    for profile, creds in list(SESSIONS.items()):
        if isinstance(creds, dict) and all(isinstance(creds.get(k), str) and creds.get(k) for k in keys):
            data[profile] = {"kind": "saml", "credentials": {k: creds[k] for k in keys}}
    return data


def _write_cache_payload(data):
    """Atomically write the user-only cache file; failure warns, never breaks the in-memory cache and is returned."""
    path = os.path.abspath(_cache_file())
    try:
        from jupyterlab_vault_extension.vault import store
        directory = os.path.dirname(path)
        _ensure_dir(directory)
        os.chmod(directory, 0o700)
        store._write(path, data)
    except Exception as e:
        log_line(logging.WARNING, f"cache file write failed: {type(e).__name__}")
        return e


def _persist_cache():
    with _CACHE_LOCK:
        return _write_cache_payload(_persisted_cache())


def _normalized_expires(value):
    """A timezone-naive stored timestamp read as UTC and emitted offset-aware; other values stay as stored."""
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return value
    return value if when.tzinfo is not None else _parse_expiration(value).isoformat()


def _parse_expiration(value):
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _expired(entry, now=None):
    """Whether a state entry's expires timestamp is at or before now; naive times are UTC."""
    end = _parse_expiration(entry.get("expires")) if isinstance(entry, dict) else None
    if end is None:
        return False
    return end <= (datetime.now(timezone.utc) if now is None else now)


def _session_creds_stale(creds, state_expires, now=None):
    """Whether cached SAML credentials expired or end before the profile's state expires."""
    end = _parse_expiration(creds.get("Expiration")) if isinstance(creds, dict) else None
    if end is None:
        return False
    if end <= (datetime.now(timezone.utc) if now is None else now):
        return True
    state_end = _parse_expiration(state_expires)
    return state_end is not None and end < state_end


def _drop_cached(expired=(), stale=()):
    """Drop the named profiles' caches from memory and persist the file once if anything was removed."""
    with _CACHE_LOCK:
        changed = False
        for name in expired:
            if TOKENS.pop(name, None) is not None:
                changed = True
            STATIC_KEYS.pop(name, None)
        for name in (*expired, *stale):
            if SESSIONS.pop(name, None) is not None:
                changed = True
        if changed:
            _persist_cache()
        return changed


def _expire_profile_caches(profile):
    """Drop every cached secret of an expired profile from memory and the persistent cache file."""
    _drop_cached(expired=(profile,))


def _drop_stale_session(profile, state_expires):
    """Drop a stale cached SAML session from memory and the persistent cache; True when dropped."""
    with _CACHE_LOCK:
        if not _session_creds_stale(SESSIONS.get(profile), state_expires):
            return False
        return _drop_cached(stale=(profile,))


def load_cached_secrets():
    """Restore the temporary caches from the cache file; drop invalid or expired entries and rewrite."""
    path = _cache_file()
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read()
    except FileNotFoundError:
        return
    except OSError as e:
        log_line(logging.WARNING, f"cache file read failed: {type(e).__name__}")
        return
    try:
        data = json.loads(raw)
    except ValueError:
        log_line(logging.WARNING, "cache file is not valid JSON; ignoring it")
        return
    if not isinstance(data, dict):
        log_line(logging.WARNING, "cache file is not a JSON object; ignoring it")
        return
    try:
        active = {p["name"]: p for p in profiles()}
    except (Exception, SystemExit):
        log_line(logging.WARNING, "profiles could not be read; leaving cache file unchanged")
        return
    try:
        with open(STATE, encoding="utf-8") as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {}
    except (OSError, ValueError) as e:
        log_line(logging.WARNING, f"state file could not be read ({type(e).__name__}); leaving cache file unchanged")
        return
    if not isinstance(state, dict):
        log_line(logging.WARNING, "state file is not a JSON object; leaving cache file unchanged")
        return
    now = datetime.now(timezone.utc)
    keys = ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")
    cleaned = {}
    with _CACHE_LOCK:
        for name, entry in data.items():
            p = active.get(name) if isinstance(name, str) else None
            last = state.get(name) if isinstance(name, str) else None
            if not p or not isinstance(entry, dict) or not isinstance(last, dict) or last.get("cache_token") is not True:
                continue
            if _expired(last, now):
                continue
            method, kind = p.get("method"), entry.get("kind")
            if method == "portal-token" and kind == "portal-token":
                if last.get("token") is False:
                    continue
                token, sso_region = entry.get("token"), entry.get("sso_region")
                if isinstance(token, str) and token and isinstance(sso_region, str) and sso_region:
                    TOKENS[name] = (token, sso_region)
                    cleaned[name] = {"kind": "portal-token", "token": token, "sso_region": sso_region}
            elif method in ("saml-passkey", "saml-azlogin") and kind == "saml":
                creds = entry.get("credentials")
                if not isinstance(creds, dict) or not all(isinstance(creds.get(k), str) and creds.get(k) for k in keys):
                    continue
                if (_parse_expiration(creds["Expiration"]) is None
                        or _session_creds_stale(creds, last.get("expires"), now)):
                    continue
                saved = {k: creds[k] for k in keys}
                SESSIONS[name] = saved
                cleaned[name] = {"kind": "saml", "credentials": dict(saved)}
    if cleaned != data:
        _write_cache_payload(cleaned)


def _cache_allowed(profile, kind):
    """Whether profile may keep cached secrets of kind now: active, Token cache on, matching method."""
    current = next((p for p in profiles() if p["name"] == profile), None)
    if current is None or current.get("cache_token") is not True:
        return False
    if kind == "saml":
        return current.get("method") in ("saml-passkey", "saml-azlogin")
    return current.get("method") == kind


def cache_token(profile, token, sso_region):
    with _CACHE_LOCK:
        TOKENS[profile] = (token, sso_region)
        _persist_cache()


def cached_token(profile):
    """(token, SSO region) from the memory cache, or None."""
    return TOKENS.get(profile)


def cache_session(profile, creds):
    with _CACHE_LOCK:
        SESSIONS[profile] = dict(creds)
        _persist_cache()


def uncache_token(profile):
    with _CACHE_LOCK:
        TOKENS.pop(profile, None)
        _persist_cache()


def uncache_profile(profile, required=False):
    """Drop the profile's cached secrets; with required a failed cache file write keeps them and raises."""
    with _CACHE_LOCK:
        dropped = [(cache, cache.pop(profile)) for cache in (TOKENS, SESSIONS, STATIC_KEYS) if profile in cache]
        failed = _persist_cache()
        if required and failed:
            for cache, entry in dropped:
                cache[profile] = entry
            raise failed


def _vault_call(call):
    """Run a vault call under the caller name of its profile."""
    @functools.wraps(call)
    def run(profile):
        with caller_env("aws", profile):
            return call(profile)
    return run


@_vault_call
def vault_token(profile):
    """(token, SSO region) from the vault entry aws-sso-token/<profile>."""
    from jupyterlab_vault_extension.vault import Vault
    entry = Vault().export("aws-sso-token/" + profile)
    return entry.get("password", ""), json.loads(entry.get("notes") or "{}").get("sso_region")


@_vault_call
def vault_refresh(profile):
    """Refresh bundle JSON text from aws-sso-refresh/<profile>, or None when there is no entry."""
    from jupyterlab_vault_extension.vault import Vault
    from jupyterlab_vault_extension.vault.client import VaultClientError
    try:
        return Vault().get("aws-sso-refresh/" + profile)
    except VaultClientError as e:
        if e.code == "entry-not-found":
            return None
        raise


@_vault_call
def vault_session(profile):
    """The profile's STS session credentials from aws-session/<p> and aws-session-token/<p>."""
    from jupyterlab_vault_extension.vault import Vault
    vault = Vault()
    session, token = vault.export("aws-session/" + profile), vault.export("aws-session-token/" + profile)

    def notes_of(entry):
        raw = entry.get("notes")
        if isinstance(raw, dict):
            return raw
        try:
            return json.loads(raw or "{}")
        except (TypeError, ValueError):
            return {}

    notes, token_notes = notes_of(session), notes_of(token)
    expires = (notes.get("expires") or token_notes.get("expires"))
    return {"AccessKeyId": session.get("username", ""),
            "SecretAccessKey": session.get("password", ""),
            "SessionToken": token.get("password", ""),
            "Expiration": expires}


@_vault_call
def vault_static(profile):
    """The profile's static key entry (AccessKeyId, SecretAccessKey) from the vault."""
    cfg = az.read_profile(profile)
    is_static, service = _credential_process_static(cfg.get("credential_process", ""))
    if not is_static or not service:
        raise ValueError(f"profile {profile} has no aws-credential-vault credential_process")
    from jupyterlab_vault_extension.vault import Vault
    entry = Vault().export("aws/" + service)
    return {"AccessKeyId": entry.get("username", ""), "SecretAccessKey": entry.get("password", "")}


def fill_token_cache(profile):
    """Cache the portal token while the vault is unlocked; (token, SSO region), or None when the entry is absent."""
    try:
        token, sso_region = vault_token(profile)
    except (Exception, SystemExit):
        uncache_token(profile)
        return None
    if not token:
        uncache_token(profile)
        return None
    cache_token(profile, token, sso_region)
    helper.note_state(profile, vault_synced=True)
    return token, sso_region


@_profile_lock  # login() writes the two entries that this reads
def fill_session_cache(profile):
    """Cache the SAML session credentials from the vault; None when unreadable."""
    try:
        creds = vault_session(profile)
    except (Exception, SystemExit):
        with _CACHE_LOCK:
            SESSIONS.pop(profile, None)
            _persist_cache()
        return None
    if not all(creds.get(k) for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")):
        with _CACHE_LOCK:
            SESSIONS.pop(profile, None)
            _persist_cache()
        return None
    cache_session(profile, creds)
    helper.note_state(profile, vault_synced=True)
    return creds


def fill_static_cache(profile):
    """Cache the static key from the vault; None when the entry cannot be read."""
    try:
        key = vault_static(profile)
    except (Exception, SystemExit):
        STATIC_KEYS.pop(profile, None)
        return None
    if not (key.get("AccessKeyId") and key.get("SecretAccessKey")):
        STATIC_KEYS.pop(profile, None)
        return None
    STATIC_KEYS[profile] = key
    helper.note_state(profile, vault_synced=True)
    return key


def fill_cache(profile):
    """Fill the profile's memory cache from the vault for its authentication method."""
    current = next((p for p in profiles() if p["name"] == profile), None)
    if current is None:
        raise ValueError(f"profile {profile!r} is not a bridge profile")
    if _expired(current):
        return None
    if current["method"] == "static-vault":
        return fill_static_cache(profile)
    if current["method"] in ("saml-passkey", "saml-azlogin"):
        return fill_session_cache(profile)
    return fill_token_cache(profile)


def _bundle_start_url(bundle):
    try:
        data = json.loads(bundle) if isinstance(bundle, str) else bundle
        url = data.get("start_url") if isinstance(data, dict) else None
        return canonical_portal_url(url) or None
    except (TypeError, ValueError):
        return None


def _renewal_error(step, detail="", status=401):
    """Redacted renewal failure text naming the failing step and safe OAuth detail."""
    text = f"the access portal answered HTTP {status} at step={step}"
    return f"{text} ({detail})" if detail else text


@_profile_lock
def _active_profile(profile):
    """The profile as GET /profiles shows it; ValueError when a rename or a removal took it away."""
    current = next((p for p in profiles() if p["name"] == profile), None)
    if current is None:
        raise ValueError(f"profile {profile!r} is not a bridge profile")
    return current


@_profile_lock
def _renewal_failed(profile, error):
    """Record a failed renewal; False, and no record, when a rename or a removal took the profile away."""
    if not _config_has_profile(profile) or read_state().get(profile, {}).get("excluded") is True:
        return False
    RENEWAL[profile] = {"state": "failed", "error": error}
    log_line(logging.ERROR, f"renewal of {profile} failed: {error}")
    return True


@_profile_lock
def _ask_unlock(profile, last):
    """Whether this renewal sends the one unlock request of the credential period; the request is recorded."""
    az.read_profile(profile)  # refuse a name that a rename took away before the vault asks for an unlock
    _active_profile(profile)
    if profile in WAITING or vault_unlocked() or ASKED.get(profile) == last.get("expires"):
        return False
    WAITING.add(profile)
    ASKED[profile] = last.get("expires")
    RENEWAL[profile] = {"state": "unlock", "until": now_iso(UNLOCK_WAIT)}
    log_line(logging.INFO, f"vault locked for {profile}; requesting unlock")
    return True


def _request_unlock(profile, last):
    """Send the unlock request when it is due and wait for it, without the lock of the profile; whether it was sent."""
    if not _ask_unlock(profile, last):
        return False
    try:
        if _unlock_vault(profile):
            log_line(logging.INFO, f"vault unlocked for {profile}")
        else:
            log_line(logging.WARNING, f"vault stayed locked for {profile}; renewal defers")
    finally:
        WAITING.discard(profile)
    return True


def renew(profile, last):
    """Renew the credentials of a portal profile after the unlock request, when one is due; see _renew()."""
    _request_unlock(profile, last)
    return _renew(profile)


@_profile_lock
def _renew(profile):
    """New role credentials from the portal token or, on HTTP 401, from the stored refresh
    token while the profile state refresh_token is true. With the vault locked, the cached
    portal token is used if the profile's Token cache switch is on. A refresh token rotation happens only with the vault unlocked:
    the rotated access token and refresh bundle are written to the vault at once, and a
    locked vault on HTTP 401 keeps the token and records locked. Credentials go to the
    helper's cache and the state file, and to the vault when it is unlocked. A terminal
    refresh error marks the session signed out; a transient one leaves the token state
    and raises so the page shows the failed renewal. Returns the new expiry, None when deferred."""
    _active_profile(profile)  # a rename or a removal can have happened during the wait for the unlock
    last = read_state().get(profile, {})
    unlocked = vault_unlocked()
    if unlocked:
        token, sso_region = vault_token(profile)
        bundle = vault_refresh(profile) if last.get("refresh_token") else None
        if _cache_allowed(profile, "portal-token"):
            cache_token(profile, token, sso_region)
    else:
        cached = cached_token(profile) if _cache_allowed(profile, "portal-token") else None
        token, sso_region = cached or (None, None)
        bundle = None
        if token:
            log_line(logging.INFO, f"renewal of {profile} using cached portal token while vault locked")
    _note_renew_secret(token, bundle)
    if not token:
        RENEWAL[profile] = {"state": "locked"}
        if not unlocked:
            log_line(logging.WARNING, f"renewal of {profile} deferred: vault locked and no cached portal token")
        else:
            log_line(logging.WARNING, f"renewal of {profile} deferred: no portal token stored")
        return
    cfg = az.read_profile(profile)
    account, role_name = cfg["portal_account_id"], cfg.get("portal_role_name", "")
    refreshed, updated_text = False, None

    def sign_out(step, detail=""):
        helper.note_state(profile, token=False, refresh_token=False, auto_renew=False)
        uncache_profile(profile)
        raise ValueError(_renewal_error(step, detail)) from None

    try:
        c = helper.role_credentials(token, sso_region, account, role_name)
        _note_renew_secret(c)
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise ValueError(f"the access portal answered HTTP {e.code}") from None
        if not bundle:
            if not unlocked:  # locked: the vault refresh bundle stays valid; retry when unlocked
                RENEWAL[profile] = {"state": "locked"}
                log_line(logging.WARNING, f"renewal of {profile} deferred: vault locked and no refresh bundle")
                return
            sign_out("portal-token", "no refresh bundle")
        try:
            new_token, updated = helper.refresh_access_token(bundle)
            _note_renew_secret(new_token, updated)
        except helper.OAuthTerminalError as e:
            detail = str(e.code or "unknown")
            if e.description:
                detail += f": {e.description}"
            sign_out("oidc-refresh", detail)
        with _state_lock():
            if _refresh_disabled(profile):
                sign_out("disable-guard")
            updated_text = updated if isinstance(updated, str) else json.dumps(updated)
            obtained = now_iso()
            az.write_vault_entries([
                {"name": f"aws-sso-token/{profile}",
                 "fields": {"password": new_token,
                            "notes": {"obtained": obtained, "sso_region": sso_region,
                                      "start_url": canonical_portal_url(
                                          last.get("start_url") or _bundle_start_url(updated_text) or "")}}},
                {"name": f"aws-sso-refresh/{profile}",
                 "fields": {"password": updated_text}}])
        try:
            c = helper.role_credentials(new_token, sso_region, account, role_name)
            _note_renew_secret(c)
        except urllib.error.HTTPError as e2:
            if e2.code == 401:
                sign_out("portal-retry-after-refresh")
            raise ValueError(f"the access portal answered HTTP {e2.code}") from None
        if _refresh_disabled(profile):
            sign_out("disable-guard")
        token, refreshed = new_token, True
    if unlocked:
        az.write_session_to_vault(profile, c)
    helper.store(profile, json.dumps(c) + "\n")
    if refreshed:
        with _state_lock():
            if _refresh_disabled(profile):
                sign_out("disable-guard")
            if _cache_allowed(profile, "portal-token"):
                cache_token(profile, token, sso_region)
            issued = now_iso()
            helper.note_state(profile, expires=c["Expiration"], expires_estimated=False, token=True,
                              refresh_token=True, issued=issued, token_obtained=issued)
    else:
        with _state_lock():
            helper.note_state(profile, expires=c["Expiration"], expires_estimated=False, token=True,
                              issued=now_iso())
    RENEWAL.pop(profile, None)
    ASKED.pop(profile, None)
    log_line(logging.INFO, f"renewed {profile} until {c['Expiration']}")
    return c["Expiration"]


def renew_now(profile):
    """Renew a portal profile now for the HTTP /renew route; return its new expiry."""
    if _active_profile(profile).get("kind") != "portal":
        raise ValueError(f"profile {profile!r} is not a portal profile")
    seen, asked = [], False
    context = _RENEW_SECRETS.set(seen)
    try:
        try:
            asked = _request_unlock(profile, read_state().get(profile, {}))
            expires = _renew(profile)
        except (Exception, SystemExit) as e:
            error = _redact_renew_error(e, profile, seen)
            if asked:  # the request of another renewal that still waits stays the only one
                ASKED.pop(profile, None)
            _renewal_failed(profile, error[:200])
            raise ValueError(error) from None
    finally:
        _RENEW_SECRETS.reset(context)
    if not expires:
        raise ValueError(f"renewal of {profile} failed: the vault stayed locked")
    return {"profile": profile, "expires": expires}


def portal_device_start(profile):
    """Start an IAM Identity Center SSO OIDC device sign-in for a portal profile; return the
    public approval details. Pending state (client secret and device code) stays in memory."""
    portal = next((p for p in profiles() if p["name"] == profile and p["kind"] == "portal"), None)
    if not portal:
        raise ValueError(f"profile {profile!r} is not a portal profile")
    cfg = az.read_profile(profile)
    if "portal_account_id" not in cfg:
        raise ValueError(f"profile {profile} has no portal_account_id")
    last = read_state().get(profile, {})
    start_url = canonical_portal_url(portal.get("start_url") or last.get("start_url")
                                     or cfg.get("portal_start_url", ""))
    if not start_url:
        raise ValueError(f"profile {profile} has no access portal start URL; set portal_start_url "
                         "or sign in once with the bookmarklet")
    sso_region = last.get("sso_region")
    if not sso_region:
        raise ValueError(f"no SSO region recorded for {profile}; sign in once with the bookmarklet "
                         "so the bridge records the SSO region")
    pending = helper.start_device_login(start_url, sso_region)
    expires_at = pending.get("expires_at")
    pending.update(profile=profile, last_poll=0.0, expires=expires_at)
    PENDING[profile] = pending
    try:
        expires_in = max(0, int((datetime.fromisoformat(expires_at) - datetime.now(timezone.utc)).total_seconds()))
    except (TypeError, ValueError):
        expires_in = 600
    return {"profile": profile,
            "url": pending.get("verification_uri_complete") or pending.get("verification_uri"),
            "user_code": pending.get("user_code", ""), "expires_in": expires_in}


def portal_device_cancel(profile):
    """Drop a pending SSO OIDC device sign-in from the bridge's memory."""
    if not isinstance(profile, str) or not profile:
        raise ValueError("profile is required")
    PENDING.pop(profile, None)
    return {"profile": profile, "pending": False}


def _delete_vault_entry(name):
    """Delete one vault entry; return whether the vault accepted the delete, never raises."""
    try:
        from jupyterlab_vault_extension.vault.client import request
        request("POST", "delete", {"name": name})
        return True
    except (Exception, SystemExit):
        return False


def portal_device_disable(profile):
    """Turn auto-renew off for an active portal profile: clear a pending login, set
    state auto_renew false, refresh_token false and queue aws-sso-refresh/<profile> for deletion,
    deleting it now when the vault is unlocked. A missing entry, a failed delete or a locked
    vault never fails the disable; refresh_delete_pending stays true until the delete succeeds."""
    portal = (isinstance(profile, str)
              and next((p for p in profiles() if p["name"] == profile and p["kind"] == "portal"), None))
    if not portal:
        raise ValueError(f"profile {profile!r} is not a portal profile")
    PENDING.pop(profile, None)
    with _state_lock():
        helper.note_state(profile, auto_renew=False, refresh_token=False, refresh_delete_pending=True)
        if vault_unlocked() and _delete_vault_entry(f"aws-sso-refresh/{profile}"):
            helper.note_state(profile, refresh_delete_pending=False)
    return {"profile": profile, "refresh_token": False, "disabled": True}


def retry_pending_refresh_deletes(state=None):
    """Delete queued aws-sso-refresh/<profile> entries for disabled profiles once the vault is
    unlocked, clearing each pending flag only when its delete succeeded. Never unlocks the vault.
    Return the number of pending flags cleared."""
    state = read_state() if state is None else state
    pending = ({name for name, entry in state.items()
                if isinstance(entry, dict) and entry.get("refresh_delete_pending") is True}
               if isinstance(state, dict) else set())
    if not pending:
        return 0
    names = [p["name"] for p in profiles() if p["kind"] == "portal" and p["name"] in pending]
    if not names:
        return 0
    try:
        unlocked = vault_unlocked()
    except (Exception, SystemExit):
        return 0
    if not unlocked:
        return 0
    cleared = 0
    for name in names:
        with _state_lock():
            entry = read_state().get(name)
            if not (isinstance(entry, dict) and entry.get("refresh_delete_pending") is True):
                continue
            if _delete_vault_entry(f"aws-sso-refresh/{name}"):
                helper.note_state(name, refresh_delete_pending=False)
                cleared += 1
    return cleared


def portal_device_status(profile):
    """Poll a pending SSO OIDC device sign-in and renew the profile when it is done."""
    secrets = []
    answer = _poll_device_login(profile, secrets)
    if answer["status"] == "done":
        try:
            if not renew(profile, read_state().get(profile, {})):
                raise ValueError("the vault stayed locked")
        except (Exception, SystemExit) as e:
            _renewal_failed(profile, _redact(_error_text(e), secrets)[:200])
    return answer


@_profile_lock
def _poll_device_login(profile, secrets):
    """Store a pending SSO OIDC device sign-in once AWS approved it and add its secret values to secrets.
    Returns pending or done; raises ValueError on a terminal error or no pending login. A transient
    poll error returns pending and keeps the pending login."""
    pending = PENDING.get(profile) if isinstance(profile, str) else None
    if pending is None or pending.get("profile", profile) != profile:
        raise ValueError(f"no device login pending for {profile!r}; switch Auto-renew on to start one")
    if profile not in [p["name"] for p in profiles() if p["kind"] == "portal"]:
        PENDING.pop(profile, None)
        raise ValueError(f"profile {profile!r} is not a portal profile")
    now = time.time()
    try:
        interval = float(pending.get("interval", 5))
    except (TypeError, ValueError):
        interval = 5.0
    if pending.get("last_poll") and now - pending["last_poll"] < interval:
        return {"status": "pending"}
    pending["last_poll"] = now
    try:
        result = helper.poll_device_login(pending)
    except helper.OAuthTerminalError as e:
        PENDING.pop(profile, None)
        raise ValueError(f"the device login failed: {e}") from None
    except (helper.OAuthTransientError, OSError):
        return {"status": "pending"}
    if result.get("status") == "pending":
        return {"status": "pending"}
    access_token = result.get("access_token")
    refresh_token = result.get("refresh_token")
    raw_bundle = result.get("bundle")
    if not access_token or not refresh_token or not raw_bundle:
        PENDING.pop(profile, None)
        raise ValueError("AWS returned no refresh token; auto-renew was not enabled "
                         "and nothing was written")
    bundle_text = raw_bundle if isinstance(raw_bundle, str) else json.dumps(raw_bundle)
    try:
        bundle_data = json.loads(bundle_text) if isinstance(bundle_text, str) else dict(bundle_text)
    except (TypeError, ValueError):
        bundle_data = {}
    if not isinstance(bundle_data, dict):
        bundle_data = {}
    cfg = az.read_profile(profile)
    if "portal_account_id" not in cfg:
        PENDING.pop(profile, None)
        raise ValueError(f"profile {profile} has no portal_account_id")
    account, role_name = cfg["portal_account_id"], cfg.get("portal_role_name", "")
    region = cfg.get("region", "us-east-1")
    sso_region = pending.get("sso_region")
    try:
        creds = helper.role_credentials(access_token, sso_region, account, role_name)
    except urllib.error.HTTPError as e:
        raise ValueError(f"the access portal refused the new device login (HTTP {e.code}); "
                         "switch Auto-renew on to try again") from None
    except OSError as e:
        raise ValueError(f"no answer from the access portal in {sso_region} ({type(e).__name__})") from None
    role = check_role({"aws_access_key_id": creds["AccessKeyId"], "aws_secret_access_key": creds["SecretAccessKey"],
                       "aws_session_token": creds["SessionToken"]}, region, profile, cfg)
    from jupyterlab_vault_extension.vault import Vault
    from jupyterlab_vault_extension.vault.client import VaultClientError
    try:  # before the lock of the state, which a removal of any profile takes
        with caller_env("aws", profile):
            Vault().unlock()
    except VaultClientError as e:
        raise ValueError(str(e)) from None
    with _state_lock():
        if PENDING.get(profile) is not pending:
            raise ValueError("Auto-renew was cancelled or started again, or the profile was removed, "
                             "before the vault was unlocked")
        last = read_state().get(profile, {})
        start_url = canonical_portal_url(pending.get("start_url") or last.get("start_url")
                                         or cfg.get("portal_start_url") or bundle_data.get("start_url") or "")
        obtained = now_iso()
        az.write_session_to_vault(profile, creds, extra=[
            {"name": f"aws-sso-token/{profile}",
             "fields": {"password": access_token,
                        "notes": {"obtained": obtained, "sso_region": sso_region, "start_url": start_url}}},
            {"name": f"aws-sso-refresh/{profile}",
             "fields": {"password": bundle_text}}])
        helper.store(profile, json.dumps(creds) + "\n")
        save_state(profile, {**last, "role": role, "expires": creds["Expiration"], "expires_estimated": False,
                             "token": True, "refresh_token": True, "auto_renew": True,
                             "refresh_delete_pending": False, "issued": obtained, "token_obtained": obtained,
                             "sso_region": sso_region, "start_url": start_url})
    RENEWAL.pop(profile, None)
    ASKED.pop(profile, None)
    PENDING.pop(profile, None)
    if _cache_allowed(profile, "portal-token"):
        cache_token(profile, access_token, sso_region)
    secrets += _device_secrets([pending, result]) + [
        access_token, refresh_token, bundle_text, creds.get("SecretAccessKey"), creds.get("SessionToken")]
    return {"status": "done", "profile": profile, "expires": creds["Expiration"]}


def renew_tick():
    """One renewal pass for the server's 60 s PeriodicCallback; the old forever loop is gone."""
    try:
        state = read_state()
        if retry_pending_refresh_deletes(state):
            state = read_state()
        now, ps = datetime.now(timezone.utc), profiles()
        for p in ps:
            if state.get(p["name"], {}).get("vault_category_pending"):
                move_vault_entries(p["name"])
    except (Exception, SystemExit) as e:  # e.g. ~/.aws/config cannot be parsed now; the next tick reads it again
        log_line(logging.WARNING, f"renewal check skipped: {type(e).__name__}")
        ps = []
    unlocked = None
    for p in ps:
        name, last = p["name"], state.get(p["name"], {})
        started = p["kind"] != "portal" or bool(p.get("token"))
        action = None
        try:
            if p.get("renews"):
                try:
                    due = not p["renews_at"] or datetime.fromisoformat(p["renews_at"]) <= now
                except (TypeError, ValueError):
                    due = True
                if due:
                    action = "renewal"
                    renew(name, last)
                    unlocked = None
                    locked = RENEWAL.get(name, {}).get("state") == "locked"
                    _count_renewal(p, "vault-locked" if locked else "ok")
                    continue
            if (p.get("cache_token") and not p.get("token_cached") and started
                    and not _expired(state.get(name, {}), now)):
                action = "cache fill"
                if unlocked is None:
                    unlocked = vault_unlocked()
                if unlocked:
                    fill_cache(name)  # fill the profile's cache while the vault is open
                    if p["kind"] == "portal" and p["method"] == "portal-token":
                        RENEWAL.pop(name, None)
        except (Exception, SystemExit) as e:  # azlogin's vault writer raises SystemExit
            error = _redact_renew_error(e, name)[:200]
            if action == "renewal":
                if _renewal_failed(name, error):
                    _count_renewal(p, _usage_reason(e))
            else:
                log_line(logging.ERROR, f"cache fill of {name} failed: {error}")


def settings(profile, cache):
    """The page's Token cache switch for any bridge profile: keep its temporary credentials cached or drop them."""
    current = next((p for p in profiles() if p["name"] == profile), None)
    if current is None:
        raise ValueError(f"profile {profile!r} is not a bridge profile")
    cache = bool(cache)
    helper.note_state(profile, cache_token=cache)
    if not cache:
        uncache_profile(profile)
    elif vault_unlocked():
        try:
            fill_cache(profile)
        except (Exception, SystemExit):
            pass  # a locked or unreadable vault leaves the cache empty; the switch still saves
    return {"profile": profile, "cache_token": cache}


def _route_config(body):
    fields = {key: body[key] for key in CONFIG_FIELDS if key in body and key != "region"}
    return config(body.get("profile"), body.get("method"), body.get("setup_link"),
                  body.get("auto_renew", _UNSET), body.get("group", _UNSET),
                  body.get("region", _UNSET), body.get("cache_token", _UNSET),
                  fields or _UNSET, body.get("vault_category", _UNSET))


def _usage_file():
    """Beside the state file: in ~/.local/state/aws-login-bridge it would keep the legacy paths selected."""
    return os.path.join(os.path.dirname(STATE), USAGE_FILE_NAME)


def _read_usage():
    """{day: {"surface action method result": n}} of the usage file; {} when it is missing or unreadable."""
    with contextlib.suppress(Exception):
        with open(_usage_file()) as f:
            return {day: {key: int(n) for key, n in counts.items()} for day, counts in json.load(f)["days"].items()}
    return {}


def count_usage(surface, action, method, result):
    """Add 1 to today's counter of these fixed names; another value is not counted. Never raise."""
    if (surface not in USAGE_SURFACES or action not in USAGE_ACTIONS or method not in (*METHODS, "-")
            or result not in USAGE_RESULTS):
        return
    with contextlib.suppress(Exception):
        path = _usage_file()
        with _state_lock(path + ".lock"):
            days, day = _read_usage(), now_iso()[:10]
            counts, key = days.setdefault(day, {}), f"{surface} {action} {method} {result}"
            counts[key] = counts.get(key, 0) + 1
            for old in sorted(days)[:-USAGE_DAYS]:
                del days[old]
            while len(text := json.dumps({"schema": 1, "days": days})) > USAGE_MAX_BYTES and len(days) > 1:
                del days[min(days)]
            _replace_keeping_mode(path, text)


def _usage_method(profile, asked=None):
    """The sign-in method of a bridge profile, else the asked one, else "-"."""
    if profile:
        with contextlib.suppress(Exception):
            asked = next((p["method"] for p in profiles() if p["name"] == profile), asked)
    return asked if asked in METHODS else "-"


# Failures that a CLI command knows only from the bridge's sentence: a broken ~/.aws/config, then command and bridge faults.
_USAGE_CONFIG_RE = re.compile("While reading from |Source contains parsing errors|File contains no section headers"
                              "|'%' must be followed by")
_USAGE_OTHER_RE = re.compile(r"assume-role-with-saml failed|An error occurred \(|vault (write|fetch) failed|vault returned no value"
                             r"|no AWS Role attributes|not assigned\. Available|multiple roles; set|\[Errno "
                             r"|AWS returned no refresh token|no approval URL|could not (open|create)|the bridge (on|returned|stopped)")


def _usage_reason(e):
    """The reason word of a failure: from its exception types and from the HTTP status and fixed sentences in
    its text, which are all a CLI command has when a running bridge refused it."""
    text, kinds = _error_text(e), []
    while e is not None:
        kinds.append(type(e))
        e = e.__context__

    def raised(*types):
        return any(issubclass(kind, types) for kind in kinds)

    found = re.search(r"\bHTTP (?:Error )?(\d{3})\b", text)
    status = int(found.group(1)) if found else 0
    if re.search(r"\bvault (is|stayed) locked\b", text):
        return "vault-locked"
    if (raised(configparser.Error) or _USAGE_CONFIG_RE.search(text)
            or text.startswith(os.path.expanduser("~/.aws/config") + ": ")):
        return "config"
    if status == 401 or raised(helper.OAuthTerminalError) or re.search(r"the device login (failed|expired)|ExpiredToken", text):
        return "session-ended"
    if (status == 429 or status >= 500 or urllib.error.URLError in kinds
            or raised(helper.OAuthTransientError, ConnectionError, TimeoutError)
            or re.search("no answer from the access portal|urlopen error|URLError|timed out|Could not connect", text)):
        return "network"
    # A refused input is a ValueError or _CliFail that no other fault caused, or an unreadable input file.
    refused = all(issubclass(kind, (ValueError, _CliFail, urllib.error.HTTPError)) for kind in kinds)
    return ("invalid" if text.startswith("cannot read ")
            or kinds and refused and not status and not _USAGE_OTHER_RE.search(text) else "other")


def _count_renewal(p, result):
    """Count one background renewal; a failure that repeats at every pass of the loop counts once per day."""
    seen = (now_iso()[:10], result)
    if result == "ok" or COUNTED.get(p["name"]) != seen:
        count_usage("background", "renew", p["method"], result)
    COUNTED[p["name"]] = seen


class _CliFail(Exception):
    """A one-line CLI error that exits 1."""


CONFIG_FIELDS = (
    "region", "azure_tenant_id", "azure_app_id_uri", "azure_default_username",
    "azure_vault_service", "azure_default_role_arn", "portal_account_id",
    "portal_role_name", "portal_start_url", "vault_service",
)
_DEVICE_SECRET_KEYS = ("url", "user_code", "device_code", "client_secret",
                       "verification_uri", "verification_uri_complete", "access_token", "refresh_token")


def _error_text(e):
    if isinstance(e, SystemExit):
        code = e.code
        if isinstance(code, str) and code.strip():
            return _one_line(code)
        return "command failed"
    return _one_line(e) if str(e).strip() else type(e).__name__


def _redact(text, secrets):
    text = str(text)
    for secret in sorted({s for s in secrets if isinstance(s, str) and s}, key=len, reverse=True):
        text = text.replace(secret, "[redacted]")
    return text


_RENEW_SECRETS = contextvars.ContextVar("aws_bridge_renew_secrets", default=None)
_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,124}\b")
_SECRET_FIELD_RE = re.compile(
    r"""(?i)((?:aws[ _-]?)?(?:access[ _-]?key[ _-]?id|secret[ _-]?access[ _-]?key|session[ _-]?token)"""
    r"""|refresh[ _-]?token|access[ _-]?token|client[ _-]?secret|bearer[ _-]?token|portal[ _-]?token"""
    r"""|x-amz-sso_bearer_token|token|password)(["']?\s*[:=]\s*["']?)([^"'\s,;}]+)""")


def _note_renew_secret(*values):
    """Record values a renewal touches so a failure message can redact them."""
    seen = _RENEW_SECRETS.get()
    if seen is None:
        return
    for value in values:
        if isinstance(value, str):
            if value:
                seen.append(value)
            if value.lstrip().startswith("{"):
                try:
                    _note_renew_secret(json.loads(value))
                except ValueError:
                    pass
        elif isinstance(value, dict):
            _note_renew_secret(*(value.get(k) for k in (
                "AccessKeyId", "SecretAccessKey", "SessionToken", "token", "refresh_token",
                "client_secret", "access_token")))


def _local_secret_values(profile):
    values = []
    entry = TOKENS.get(profile)
    if isinstance(entry, (tuple, list)) and entry and isinstance(entry[0], str):
        values.append(entry[0])
    elif isinstance(entry, str):
        values.append(entry)
    for store, keys in ((SESSIONS, ("AccessKeyId", "SecretAccessKey", "SessionToken")),
                        (STATIC_KEYS, ("AccessKeyId", "SecretAccessKey"))):
        item = store.get(profile)
        if isinstance(item, dict):
            values += [item[k] for k in keys if isinstance(item.get(k), str) and item[k]]
    return values


def _redact_renew_error(error, profile, extra=()):
    text = _error_text(error) if isinstance(error, BaseException) else _one_line(error)
    text = _redact(text, list(extra) + _local_secret_values(profile))
    text = _KEY_ID_RE.sub("[redacted]", text)
    return _SECRET_FIELD_RE.sub(lambda m: m.group(1) + m.group(2) + "[redacted]", text)


def _device_secrets(snapshots):
    secrets = []
    for snap in snapshots:
        if isinstance(snap, dict):
            for key in _DEVICE_SECRET_KEYS:
                value = snap.get(key)
                if isinstance(value, str) and value:
                    secrets.append(value)
    return secrets


_REQUEST_SECRET_KEYS = set(_DEVICE_SECRET_KEYS) | {
    "saml", "payload", "token", "password", "aws_access_key_id",
    "aws_secret_access_key", "aws_session_token",
}


def _request_secrets(route, body):
    """Secret values in a POST body so route error text never echoes them."""
    secrets = []

    def add(value):
        if isinstance(value, str):
            if value:
                secrets.append(value)
            compact = "".join(value.split())
            if compact and compact != value:
                secrets.append(compact)
            if "%" in value and compact:
                with contextlib.suppress(Exception):
                    decoded = urllib.parse.unquote(compact)
                    if decoded:
                        secrets.append(decoded)
        elif isinstance(value, dict):
            for key, item in value.items():
                if key in _REQUEST_SECRET_KEYS:
                    add(item)
        elif isinstance(value, list):
            for item in value:
                add(item)

    if not isinstance(body, dict):
        return secrets
    if route == "/saml":
        add(body.get("saml"))
    if route == "/portal":
        payload = body.get("payload")
        add(payload)
        if isinstance(payload, str):
            with contextlib.suppress(ValueError):
                add(json.loads(payload))
            for pattern in PORTAL_RE.values():
                for match in re.finditer(pattern, payload, re.I):
                    add(match.group(1))
            for match in _SECRET_FIELD_RE.finditer(payload):
                add(match.group(3))
        elif isinstance(payload, dict):
            with contextlib.suppress(Exception):
                for match in _SECRET_FIELD_RE.finditer(json.dumps(payload)):
                    add(match.group(3))
    for key in _REQUEST_SECRET_KEYS - {"saml", "payload"}:
        add(body.get(key))
    return secrets
