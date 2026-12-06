"""First-call migration of the old credential-helper names to the new ones.

Deprecated: this module is a one-time bridge, not a permanent contract. It is kept for
the lenient period - at least one full release cycle in which the first call of any
entry point rewrote the old names - and is removed in a future major version once that
period has passed. Do not extend it with new behaviour.

The first call of `jupyterlab-vault`, `git-credential-jupyterlab-vault` or
`aws-credential-jupyterlab-vault` rewrites, once, the old names in the global git config
and in `credential_process` lines of the AWS config. An old name stays until its
replacement exists: a bare helper name needs the new helper on `PATH`; an absolute old
helper path needs the new helper beside it, except that an AWS path takes the
`PATH`-resolved new helper when there is one. A marker in the state directory records
that the rewrite ran; a call that finds it reads no configuration at all.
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
def migrate():
    """Rewrite the old names, once, then leave the configuration alone.

    A bare old helper name is rewritten only when the new binary resolves on `PATH`;
    an absolute old helper path is rewritten when the new binary sits beside it.
    Silent, and every error is swallowed so the command still runs. The marker is
    written only after every applicable rewrite succeeded, so a missing new binary
    leaves its part un-migrated and a later call retries after the install.
    """
    try:
        if os.path.exists(os.path.join(_state_dir(), MARKER)):
            return
        bare_ok = shutil.which("git-credential-" + NEW_GIT)
        git_done = _migrate_git(bare_ok)
        helper = shutil.which(NEW_AWS)
        aws_done = _migrate_aws(os.path.abspath(helper) if helper else None)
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


def _migrate_git(bare_ok):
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
                    line, unresolved = _rewrite_git(line, bare_ok)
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


def _rewrite_git(line, bare_ok):
    """The line with a bare `jupyterlab-passkey` renamed to the absolute path of
    `bare_ok`, the new helper found on PATH, when there is one - git then needs no PATH
    of ours, as after `vault git install` - or an absolute path naming the old helper,
    with any slash style and `.exe` suffix, renamed to the new helper beside it,
    everything else - quotes, spacing, a trailing comment and the line ending - as it
    was. The second value says an old name was left alone because its new target is
    not installed."""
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
        if not bare_ok:
            return line, True
        new = os.path.abspath(bare_ok)
    elif os.path.isabs(value) and _aws_name(value) == "git-credential-" + OLD_GIT:
        new = _sibling(value, "git-credential-" + NEW_GIT)
        if new is None:
            return line, True
    else:
        return line, False
    if token.startswith('"'):
        new = f'"{_escape_git(new)}"'
    else:
        new = _escape_git(new)
    return prefix + new + tail + ending, False


# --------------------------------------------------------------------------- #
# the AWS config
# --------------------------------------------------------------------------- #

# botocore accepts both `=` and `:` as the separator of a config key.
_CREDENTIAL_PROCESS = re.compile(
    r"^(\s*credential_process\s*[=:]\s*)(.*)$", re.IGNORECASE)


def _migrate_aws(helper):
    # botocore expands a variable and then `~` in the configured path, so this reads
    # the file botocore reads.
    path = os.environ.get("AWS_CONFIG_FILE") or "~/.aws/config"
    path = os.path.expanduser(os.path.expandvars(path))
    path = os.path.realpath(path) if os.path.islink(path) else path
    try:
        lines = _read(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    changed = [_rewrite_aws(line, helper) for line in lines]
    if changed != lines:
        try:
            _write(path, changed)
        except OSError:
            return False
    # A value this rewrite could not read as a new helper holds the marker back, so a
    # later call tries again.
    return not any(_names_old_helper(line) for line in changed)


def _names_old_helper(line):
    """The line's credential_process value still names an old helper. An unreadable
    value counts when the text holds an old name."""
    body, _ = _ending(line)
    match = _CREDENTIAL_PROCESS.match(body)
    if match is None:
        return False
    word, _ = _word(match.group(2))
    if word is None:
        return any(old in match.group(2) for old in (OLD_AWS, OLD_CLI))
    plain = _plain(word)
    return _aws_name(plain) == OLD_AWS or plain == OLD_CLI


def _rewrite_aws(line, helper):
    """The line with its first word migrated, the rest of the value and its comment
    kept: an old helper, plain or a path with any slash style and an optional `.exe`,
    becomes the new helper's absolute path in double quotes, so a path with whitespace
    stays one word, and a `jupyterlab-passkey` word becomes `jupyterlab-vault`, its
    quote kind kept. With no new helper on PATH, a path-named old helper is rewritten
    to the new helper beside it only when that file exists."""
    body, ending = _ending(line)
    match = _CREDENTIAL_PROCESS.match(body)
    if match is None:
        return line
    prefix, rest = match.groups()
    word, tail = _word(rest)
    if word is None:
        return line
    plain = _plain(word)
    if _aws_name(plain) == OLD_AWS:
        target = helper
        if target is None and os.path.isabs(plain):
            target = _sibling(plain, NEW_AWS)
        if target is None:
            return line
        new = f'"{target}"'
    elif plain == OLD_CLI:
        new = NEW_CLI
        if word[0] in "\"'":
            new = word[0] + new + word[0]
    else:
        return line
    return prefix + new + tail + ending


def _aws_name(plain):
    """The last path component of a word, an optional `.exe` suffix ignored whatever
    its case, so a Windows console-script path names the helper it runs."""
    name = re.split(r"[/\\]", plain)[-1]
    return name[:-4] if name.lower().endswith(".exe") else name


def _plain(word):
    """The word without a matching pair of surrounding quotes, backslashes left
    literal as botocore's shell split leaves them."""
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        return word[1:-1]
    return word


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
    if text.startswith("'"):
        index = text.find("'", 1)
        if index < 0:
            return None, ""
        return text[:index + 1], text[index + 1:]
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
    """The token's value as git's config parser reads it: a surrounding quote pair
    removed and the backslash and double-quote escapes resolved, in a quoted value and
    an unquoted one alike - git writes a literal backslash doubled in both forms."""
    if len(token) >= 2 and token[0] == token[-1] == '"':
        token = token[1:-1]
    return re.sub(r'\\([\\"])', r"\1", token)


def _escape_git(value):
    """The value spelled for a git config file: a backslash and a double quote escaped,
    so git's parser reads the path back."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _continued(line):
    """The line ends with an odd number of backslashes, so the next one continues it."""
    body, _ = _ending(line)
    return (len(body) - len(body.rstrip("\\"))) % 2 == 1


def _sibling(path, name):
    """The file `name` beside `path`, the old value's `.exe` suffix kept; an
    extensionless old value also accepts the `.exe` target."""
    directory = os.path.dirname(path)
    suffix = ".exe" if path.lower().endswith(".exe") else ""
    candidates = [name + suffix]
    if not suffix:
        candidates.append(name + ".exe")
    for candidate in candidates:
        sibling = os.path.join(directory, candidate)
        if os.path.exists(sibling):
            return sibling
    return None
