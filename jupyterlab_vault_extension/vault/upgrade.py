"""First-call migration of the old credential-helper names to the new ones.

Deprecated: this module is a one-time bridge, not a permanent contract. It is kept for
the lenient period - at least one full release cycle in which the first call of any
entry point rewrote the old names - and is removed in a future major version once that
period has passed. Do not extend it with new behaviour.

The first call of `jupyterlab-vault`, `git-credential-jupyterlab-vault` or
`aws-credential-jupyterlab-vault` rewrites, once, the old names in the global git config
and in `credential_process` lines of the AWS config. A marker in the state directory
records that the rewrite ran; a call that finds it reads no configuration at all.
"""

import os
import re
import shutil
import stat
import tempfile

from .holders import _state_dir

NEW_GIT = "jupyterlab-vault"                       # git expands it to git-credential-...
OLD_GIT = "jupyterlab-passkey"
NEW_AWS = "aws-credential-jupyterlab-vault"
OLD_AWS = "aws-credential-jupyterlab-passkey"
NEW_CLI = "jupyterlab-vault"
OLD_CLI = "jupyterlab-passkey"
MARKER = "renamed-cli.done"


# Deprecated: a one-time bridge, removed in a future major version after the lenient
# period - at least one full release cycle in which the first call rewrote the old
# names. Do not extend this migration with new behaviour.
def migrate(from_cli=False):
    """Rewrite the old names, once, then leave the configuration alone.

    `from_cli` says the running entry point is `jupyterlab-vault` itself, which always
    resolves; the helpers run this only when their new binary resolves on PATH. Silent,
    and every error is swallowed so the command still runs. The marker is written only
    after every applicable rewrite succeeded, so a missing new binary leaves its part
    un-migrated and a later call retries after the install.
    """
    try:
        if os.path.exists(os.path.join(_state_dir(), MARKER)):
            return
        if from_cli or shutil.which("git-credential-" + NEW_GIT):
            git_done = _migrate_git()
        else:
            git_done = False
        helper = shutil.which(NEW_AWS)
        aws_done = _migrate_aws(os.path.abspath(helper)) if helper else False
        if git_done and aws_done:
            _write_marker()
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# git's global config
# --------------------------------------------------------------------------- #

_HEADER = re.compile(r'^\s*\[\s*([^\s\]]+)(?:\s+"(?:[^"\\]|\\.)*")?\s*\]')
_HELPER = re.compile(r"^(\s*helper\s*=\s*)(.*)$", re.IGNORECASE)


def _git_files():
    """The two files a global git config lives in, in the order git reads them."""
    home = os.path.expanduser("~")
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    return os.path.join(home, ".gitconfig"), os.path.join(xdg, "git", "config")


def _migrate_git():
    done = True
    for path in _git_files():
        path = os.path.realpath(path) if os.path.islink(path) else path
        try:
            lines = _read(path)
        except FileNotFoundError:
            continue
        except OSError:
            done = False
            continue
        changed, section, continued, skipped = [], None, False, False
        for line in lines:
            if not continued:
                header = _HEADER.match(line)
                if header is not None:
                    section = header.group(1).partition(".")[0].lower()
                elif section == "credential":
                    line, unresolved = _rewrite_git(line)
                    skipped = skipped or unresolved
            changed.append(line)
            continued = _continued(line)
        if skipped:
            done = False
        if changed != lines:
            try:
                _write(path, changed)
            except OSError:
                done = False
    return done


def _rewrite_git(line):
    """The line with a helper value exactly `jupyterlab-passkey`, or an absolute path
    whose basename is the old helper's, renamed, everything else - quotes, spacing, a
    trailing comment and the line ending - as it was. The second value says an old
    absolute path was left alone because its new target is not installed."""
    body, ending = _ending(line)
    match = _HELPER.match(body)
    if match is None:
        return line, False
    prefix, rest = match.groups()
    token, tail = _token(rest)
    if token is None:
        return line, False
    value = _unquote(token)
    if value == OLD_GIT:
        new = NEW_GIT
    elif os.path.isabs(value) and os.path.basename(value) == "git-credential-" + OLD_GIT:
        new = os.path.join(os.path.dirname(value), "git-credential-" + NEW_GIT)
        if not os.path.exists(new):
            return line, True
    else:
        return line, False
    if token.startswith('"'):
        new = f'"{new}"'
    return prefix + new + tail + ending, False


# --------------------------------------------------------------------------- #
# the AWS config
# --------------------------------------------------------------------------- #

_CREDENTIAL_PROCESS = re.compile(r"^(\s*credential_process\s*=\s*)(.*)$", re.IGNORECASE)


def _migrate_aws(helper):
    path = os.environ.get("AWS_CONFIG_FILE") or os.path.expanduser("~/.aws/config")
    path = os.path.realpath(path) if os.path.islink(path) else path
    try:
        lines = _read(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    changed = [_rewrite_aws(line, helper) for line in lines]
    if changed == lines:
        return True
    try:
        _write(path, changed)
    except OSError:
        return False
    return True


def _rewrite_aws(line, helper):
    """The line with its first word migrated, the rest of the value, its quoting and its
    comment kept: an old helper, plain or an absolute path, becomes the new helper's
    absolute path, and a `jupyterlab-passkey` word becomes `jupyterlab-vault`."""
    body, ending = _ending(line)
    match = _CREDENTIAL_PROCESS.match(body)
    if match is None:
        return line
    prefix, rest = match.groups()
    word, tail = _word(rest)
    if word is None:
        return line
    plain = _unquote(word)
    if os.path.basename(plain) == OLD_AWS:
        new = f'"{helper}"' if word.startswith('"') else helper
    elif plain == OLD_CLI:
        new = f'"{NEW_CLI}"' if word.startswith('"') else NEW_CLI
    else:
        return line
    return prefix + new + tail + ending


# --------------------------------------------------------------------------- #
# shared reading and writing
# --------------------------------------------------------------------------- #


def _read(path):
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as stream:
        return stream.readlines()


def _write(path, lines):
    """Replace `path` through a temporary file in its directory, mode kept, so a failure
    leaves the original whole."""
    directory = os.path.dirname(path) or "."
    fd, temp = tempfile.mkstemp(dir=directory, prefix="." + os.path.basename(path) + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape",
                       newline="") as stream:
            stream.writelines(lines)
        os.chmod(temp, stat.S_IMODE(os.stat(path).st_mode))
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _write_marker():
    path = os.path.join(_state_dir(), MARKER)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write("renamed\n")


def _ending(line):
    """The line without its ending, and the ending itself."""
    for ending in ("\r\n", "\r", "\n"):
        if line.endswith(ending):
            return line[:-len(ending)], ending
    return line, ""


def _word(text):
    """The first word of the text after `=`: its exact spelling, quotes kept, and the
    text after it. None when a quoted word is not closed."""
    if text.startswith('"'):
        index = 1
        while index < len(text):
            if text[index] == "\\":
                index += 2
                continue
            if text[index] == '"':
                return text[:index + 1], text[index + 1:]
            index += 1
        return None, ""
    match = re.match(r"\S+", text)
    if match is None:
        return None, ""
    return match.group(), text[match.end():]


def _token(text):
    """The whole value of the text after `=`: its exact spelling, quotes kept, and the
    text after it. An unquoted value ends before a `#` or `;` comment. None when a
    quoted value is not closed."""
    if text.startswith('"'):
        return _word(text)
    comment = min((index for index in (text.find("#"), text.find(";")) if index >= 0),
                  default=len(text))
    raw = text[:comment]
    token = raw.rstrip()
    return token, raw[len(token):] + text[comment:]


def _unquote(token):
    if len(token) >= 2 and token[0] == token[-1] == '"':
        return re.sub(r"\\(.)", r"\1", token[1:-1])
    return token


def _continued(line):
    """The line ends with an odd number of backslashes, so the next one continues it."""
    body, _ = _ending(line)
    return (len(body) - len(body.rstrip("\\"))) % 2 == 1
