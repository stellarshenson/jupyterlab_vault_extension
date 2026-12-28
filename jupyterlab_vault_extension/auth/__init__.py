"""The auth module of jupyterlab_vault_extension: AWS bridge core, azlogin and page assets."""
import contextlib
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import threading


def _one_line(text):
    return " ".join(str(text).split()) or "command failed"


# Skill assets live in the source tree beside this package and, once installed, in
# the wheel's shared-data directory under sys.prefix.
_REPO_SKILL_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    ".agents", "skills", "aws-authentication")
_INSTALLED_SKILL_DIR = os.path.join(
    sys.prefix, "share", "jupyter", "agents", "skills", "aws-authentication")
SKILL_DIR = next(
    (d for d in (_REPO_SKILL_DIR, _INSTALLED_SKILL_DIR) if os.path.isdir(d)), _REPO_SKILL_DIR)
SCRIPTS_DIR = os.path.join(SKILL_DIR, "scripts")

# The credential helpers: the session helper asks the access portal for role credentials and
# holds the bridge state; the static helper reads aws/<service> from the vault.
SESSION_HELPER_NAME = "aws-session-credential-vault"
VAULT_HELPER_NAME = "aws-credential-vault"
HELPER_ENV = "AWS_LOGIN_BRIDGE_HELPER"
SESSION_CP_ENV = "AWS_LOGIN_BRIDGE_SESSION_CP"
VAULT_CP_ENV = "AWS_LOGIN_BRIDGE_VAULT_CP"
HELPER_SIGNATURE = b"AWS credential_process helper: serve the session from the vault."


def load_script(name, path):
    """Load a skill script as a module without writing bytecode into the skill tree."""
    spec = importlib.util.spec_from_file_location(
        name, path, loader=importlib.machinery.SourceFileLoader(name, path))
    module = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def _installed_helper(name):
    return os.path.expanduser(os.path.join("~", ".aws", name))


def _bundled_helper(name):
    return os.path.join(SCRIPTS_DIR, name)


def _stale_session_helper(path):
    """True when an installed session helper differs from the bundled script and could not be replaced."""
    try:
        with open(path, "rb") as f:
            current = f.read()
        with open(_bundled_helper(SESSION_HELPER_NAME), "rb") as f:
            bundled = f.read()
    except OSError:
        return False
    if current == bundled or HELPER_SIGNATURE not in current:
        return False
    try:
        fd, tmp = tempfile.mkstemp(prefix=".aws-session-credential-vault.",
                                   dir=os.path.dirname(path))
    except OSError:
        return True
    try:
        os.fchmod(fd, 0o700)
        with os.fdopen(fd, "wb") as f:
            f.write(bundled)
        os.replace(tmp, path)
        return False
    except OSError:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        return True


def resolve_helper(env_name, name, skip_stale=False):
    """Helper path: env override, existing ~/.aws copy, then the bundled skill script.

    With skip_stale a stale installed session helper is replaced from the bundled script,
    or skipped and the bundled script used when the replacement fails.
    """
    candidates = []
    override = os.environ.get(env_name)
    if override:
        candidates.append((override, False))
    candidates.append((_installed_helper(name), True))
    bundled = _bundled_helper(name)
    candidates.append((bundled, False))
    for path, installed in candidates:
        if path and os.path.isfile(path):
            if skip_stale and installed and name == SESSION_HELPER_NAME and _stale_session_helper(path):
                continue
            return path
    return bundled


_HELPER_MODULES = {}
_HELPER_LOCK = threading.Lock()


def load_helper(path):
    """The helper script at path, loaded once and reused for that path."""
    with _HELPER_LOCK:
        module = _HELPER_MODULES.get(path)
        if module is None:
            module = load_script("helper", path)
            _HELPER_MODULES[path] = module
        return module


_CALLER_LOCK = threading.RLock()  # all threads share os.environ; vault calls may nest


@contextlib.contextmanager
def caller_env(prefix, name):
    """Show '<prefix> · <name>' as the vault caller for one call; keep a stated caller and restore the old value."""
    with _CALLER_LOCK:
        from .. import cli as _cli, env as _env
        previous = os.environ.get("JUPYTERLAB_PASSKEY_CALLER")
        stated = _env.get("CALLER") or ""
        if not any(c.isprintable() and not c.isspace() for c in stated):
            label = f"{prefix} · "
            os.environ["JUPYTERLAB_PASSKEY_CALLER"] = (
                label + str(name)[: _cli.CALLER_MAX - len(label)])
        try:
            yield
        finally:
            if previous is None:
                os.environ.pop("JUPYTERLAB_PASSKEY_CALLER", None)
            else:
                os.environ["JUPYTERLAB_PASSKEY_CALLER"] = previous
