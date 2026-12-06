"""The first-call migration of the old credential-helper names.

Every test runs with HOME, XDG_CONFIG_HOME, XDG_STATE_HOME and AWS_CONFIG_FILE under
tmp_path - the conftest fixture does that for the whole suite - and with the new
helper binaries resolving from a temporary directory, so no real configuration is
read or written.
"""

import ntpath
import os
import pathlib
import stat
import subprocess
import sys
import tomllib

import pytest

from jupyterlab_vault_extension import cli
from jupyterlab_vault_extension.vault import awscred, gitcred, upgrade

ROOT = pathlib.Path(__file__).resolve().parents[2]
OLD_GIT_LINE = "[credential]\n\thelper = jupyterlab-passkey\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(home / ".aws" / "config"))
    return home


@pytest.fixture
def helpers(tmp_path, monkeypatch):
    """The new helper binaries resolve, from paths that are not installed anywhere."""
    found = {}
    for name in ("git-credential-jupyterlab-vault", "aws-credential-jupyterlab-vault"):
        path = tmp_path / "bin" / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("")
        found[name] = str(path)
    monkeypatch.setattr(upgrade.shutil, "which", found.get)
    return found


def _marker():
    return pathlib.Path(os.environ["XDG_STATE_HOME"]) / "jupyterlab-passkey" / upgrade.MARKER


def _aws_config(home, text):
    path = home / ".aws" / "config"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


GIT_CONFIG = """# kept comment
[user]
\tname = A
[credential]
\thelper = jupyterlab-passkey
\thelper = cache --timeout=60
[Credential "https://example.com"]
\thelper = "jupyterlab-passkey" # scoped
[credential "https://other.example.com"]
\thelper = store
"""

GIT_EXPECTED = """# kept comment
[user]
\tname = A
[credential]
\thelper = {helper}
\thelper = cache --timeout=60
[Credential "https://example.com"]
\thelper = "{helper}" # scoped
[credential "https://other.example.com"]
\thelper = store
"""


def test_git_helpers_are_rewritten_plain_and_url_scoped(home, helpers):
    path = home / ".gitconfig"
    path.write_text(GIT_CONFIG)
    xdg = home / ".config" / "git" / "config"
    xdg.parent.mkdir(parents=True)
    xdg.write_text("[credential]\nhelper=jupyterlab-passkey\n")

    upgrade.migrate()

    new = helpers["git-credential-jupyterlab-vault"]
    assert path.read_text() == GIT_EXPECTED.format(helper=new)
    assert xdg.read_text() == f"[credential]\nhelper={new}\n"
    assert _marker().is_file()


def test_git_absolute_helper_paths_are_rewritten_plain_and_url_scoped(home, helpers):
    target = home / "bin" / "git-credential-jupyterlab-vault"
    target.parent.mkdir()
    target.write_text("")
    old = home / "bin" / "git-credential-jupyterlab-passkey"
    path = home / ".gitconfig"
    path.write_text(
        f"[credential]\n\thelper = {old}\n"
        f'[credential "https://example.com"]\n\thelper = "{old}" # scoped\n')

    upgrade.migrate()

    assert path.read_text() == (
        f"[credential]\n\thelper = {target}\n"
        f'[credential "https://example.com"]\n\thelper = "{target}" # scoped\n')
    assert _marker().is_file()


def test_a_missing_new_helper_path_leaves_the_value_and_withholds_the_marker(home, helpers):
    old = home / "bin" / "git-credential-jupyterlab-passkey"
    text = f"[credential]\n\thelper = {old}\n"
    path = home / ".gitconfig"
    path.write_text(text)

    upgrade.migrate()

    assert path.read_text() == text
    assert not _marker().exists()


def test_git_absolute_helper_path_is_rewritten_without_the_new_helper_on_path(
        home, monkeypatch):
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    target = home / "bin" / "git-credential-jupyterlab-vault"
    target.parent.mkdir()
    target.write_text("")
    old = home / "bin" / "git-credential-jupyterlab-passkey"
    path = home / ".gitconfig"
    path.write_text(f"[credential]\n\thelper = {old}\n")

    upgrade.migrate()

    assert path.read_text() == f"[credential]\n\thelper = {target}\n"
    assert _marker().is_file()


def test_a_git_written_windows_path_is_rewritten_to_a_line_git_can_parse(
        tmp_path, monkeypatch):
    # git resolves `\\` to `\` in a quoted and in an unquoted value alike, so it writes
    # a Windows path with every backslash doubled. The rewrite must compare and write
    # the resolved path: keeping the spelling would double the directory's slashes and
    # leave the new separator bare, which git rejects as an unknown escape.
    old = r"C:\\bin\\git-credential-jupyterlab-passkey.exe"
    new = r"C:\\bin\\git-credential-jupyterlab-vault.exe"
    with monkeypatch.context() as patched:
        patched.setattr(upgrade.os, "path", ntpath)
        patched.setattr(ntpath, "exists",
                        lambda path: path.endswith("git-credential-jupyterlab-vault.exe"))
        plain, _ = upgrade._rewrite_git(f"helper = {old}\n", True)
        quoted, _ = upgrade._rewrite_git(f'helper = "{old}"\n', True)
    assert plain == f"helper = {new}\n"
    assert quoted == f'helper = "{new}"\n'
    for line in (plain, quoted):
        config = tmp_path / "gitconfig"
        config.write_text("[credential]\n\t" + line)
        done = subprocess.run(["git", "config", "--file", str(config), "--get",
                               "credential.helper"], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == r"C:\bin\git-credential-jupyterlab-vault.exe"


def test_git_exe_helper_paths_are_rewritten(home, helpers):
    target = home / "bin" / "git-credential-jupyterlab-vault.exe"
    target.parent.mkdir()
    target.write_text("")
    old = home / "bin" / "git-credential-jupyterlab-passkey.exe"
    path = home / ".gitconfig"
    path.write_text(f"[credential]\n\thelper = {old}\n")

    upgrade.migrate()

    assert path.read_text() == f"[credential]\n\thelper = {target}\n"
    assert _marker().is_file()


def test_an_extensionless_git_helper_path_takes_the_exe_target(home, helpers):
    target = home / "bin" / "git-credential-jupyterlab-vault.exe"
    target.parent.mkdir()
    target.write_text("")
    old = home / "bin" / "git-credential-jupyterlab-passkey"
    path = home / ".gitconfig"
    path.write_text(f"[credential]\n\thelper = {old}\n")

    upgrade.migrate()

    assert path.read_text() == f"[credential]\n\thelper = {target}\n"
    assert _marker().is_file()


def test_git_helper_values_that_are_more_than_the_path_stay(home, helpers):
    target = home / "bin" / "git-credential-jupyterlab-vault"
    target.parent.mkdir()
    target.write_text("")
    old = home / "bin" / "git-credential-jupyterlab-passkey"
    text = (
        f"[credential]\n\thelper = {old} --verbose\n"
        "\thelper = !git-credential-jupyterlab-passkey\n"
        "\thelper = ./git-credential-jupyterlab-passkey\n")
    path = home / ".gitconfig"
    path.write_text(text)

    upgrade.migrate()

    assert path.read_text() == text
    assert _marker().is_file()


AWS_CONFIG = """# a kept comment
[default]
region = us-east-1
credential_process = /opt/bin/other-helper default
[profile work]
region = eu-west-1
credential_process = /opt/bin/aws-credential-jupyterlab-passkey work
credential_process   =   "aws-credential-jupyterlab-passkey" work-two   # quoted
credential_process = jupyterlab-passkey work-three
"""


def test_aws_credential_process_lines_are_rewritten(home, helpers):
    path = _aws_config(home, AWS_CONFIG)
    path.chmod(0o640)
    helper = helpers["aws-credential-jupyterlab-vault"]

    upgrade.migrate()

    assert path.read_text() == f"""# a kept comment
[default]
region = us-east-1
credential_process = /opt/bin/other-helper default
[profile work]
region = eu-west-1
credential_process = "{helper}" work
credential_process   =   "{helper}" work-two   # quoted
credential_process = jupyterlab-vault work-three
"""
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert _marker().is_file()


AWS_CONFIG_FORMS = """[default]
credential_process = 'aws-credential-jupyterlab-passkey' work
credential_process : /opt/bin/aws-credential-jupyterlab-passkey.exe work-two
credential_process = "/opt/bin/aws-credential-jupyterlab-passkey.exe" work-three
credential_process = C:\\bin\\aws-credential-jupyterlab-passkey.exe work-four
credential_process = "C:\\bin\\aws-credential-jupyterlab-passkey.exe" work-five
"""


def test_aws_single_quotes_colon_and_exe_forms_are_rewritten(home, helpers):
    path = _aws_config(home, AWS_CONFIG_FORMS)
    helper = helpers["aws-credential-jupyterlab-vault"]

    upgrade.migrate()

    assert path.read_text() == f"""[default]
credential_process = "{helper}" work
credential_process : "{helper}" work-two
credential_process = "{helper}" work-three
credential_process = "{helper}" work-four
credential_process = "{helper}" work-five
"""
    assert _marker().is_file()


def test_an_aws_helper_path_with_a_space_is_written_in_double_quotes(home, helpers, monkeypatch):
    spaced = home / "bin dir" / "aws-credential-jupyterlab-vault"
    spaced.parent.mkdir()
    spaced.write_text("")
    monkeypatch.setattr(
        upgrade.shutil, "which",
        lambda name: str(spaced) if name == upgrade.NEW_AWS else helpers.get(name))
    path = _aws_config(
        home, "credential_process = aws-credential-jupyterlab-passkey work\n")

    upgrade.migrate()

    assert path.read_text() == f'credential_process = "{spaced}" work\n'
    assert _marker().is_file()


def test_aws_absolute_old_word_rewrites_to_its_sibling_without_the_new_helper_on_path(
        home, monkeypatch):
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    sibling = home / "bin" / "aws-credential-jupyterlab-vault"
    sibling.parent.mkdir()
    sibling.write_text("")
    old = home / "bin" / "aws-credential-jupyterlab-passkey"
    path = _aws_config(home, f"credential_process = {old} work\n")

    upgrade.migrate()

    assert path.read_text() == f'credential_process = "{sibling}" work\n'
    assert _marker().is_file()


def test_aws_config_file_with_a_tilde_is_expanded(home, helpers, monkeypatch):
    path = home / "config-work"
    path.write_text(
        "credential_process = /opt/bin/aws-credential-jupyterlab-passkey work\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", "~/config-work")

    upgrade.migrate()

    assert path.read_text() == (
        f'credential_process = "{helpers["aws-credential-jupyterlab-vault"]}" work\n')
    assert _marker().is_file()


def test_aws_config_file_with_a_variable_is_expanded(home, helpers, monkeypatch):
    path = home / "config-work"
    path.write_text(
        "credential_process = /opt/bin/aws-credential-jupyterlab-passkey work\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", "$HOME/config-work")

    upgrade.migrate()

    assert path.read_text() == (
        f'credential_process = "{helpers["aws-credential-jupyterlab-vault"]}" work\n')
    assert _marker().is_file()


def test_a_value_the_rewrite_cannot_read_holds_the_marker(home, helpers):
    # An unterminated quote is no word this rewrite can read, and the old name in the
    # text still asks for the rewrite: the marker waits for a later call.
    text = "credential_process = 'aws-credential-jupyterlab-passkey work\n"
    path = _aws_config(home, text)

    upgrade.migrate()

    assert path.read_text() == text
    assert not _marker().exists()

    path.write_text("credential_process = 'aws-credential-jupyterlab-passkey' work\n")
    upgrade.migrate()
    helper = helpers["aws-credential-jupyterlab-vault"]
    assert path.read_text() == f'credential_process = "{helper}" work\n'
    assert _marker().is_file()


def test_a_second_call_reads_nothing_and_leaves_the_mtimes(home, helpers, monkeypatch):
    git = home / ".gitconfig"
    git.write_text(GIT_CONFIG)
    aws = _aws_config(home, AWS_CONFIG)
    upgrade.migrate()
    assert _marker().is_file()
    before = [(os.stat(path).st_mtime_ns, path.read_bytes()) for path in (git, aws)]

    reads = []
    monkeypatch.setattr(upgrade, "_read", reads.append)
    upgrade.migrate()

    assert reads == []
    assert [(os.stat(path).st_mtime_ns, path.read_bytes()) for path in (git, aws)] == before


def test_a_missing_new_binary_leaves_the_config_and_writes_no_marker(home, monkeypatch):
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    git = home / ".gitconfig"
    git.write_text(OLD_GIT_LINE)
    aws = _aws_config(home, "credential_process = /opt/bin/"
                      "aws-credential-jupyterlab-passkey work\n")

    upgrade.migrate()

    assert git.read_text() == OLD_GIT_LINE
    assert "aws-credential-jupyterlab-passkey" in aws.read_text()
    assert not _marker().exists()

    # After the install a later call retries and finishes the migration.
    found = {"git-credential-jupyterlab-vault": "/opt/bin/git-credential-jupyterlab-vault",
             "aws-credential-jupyterlab-vault": "/opt/bin/aws-credential-jupyterlab-vault"}
    monkeypatch.setattr(upgrade.shutil, "which", found.get)
    upgrade.migrate()
    assert git.read_text() == (
        "[credential]\n\thelper = /opt/bin/git-credential-jupyterlab-vault\n")
    assert aws.read_text() == (
        'credential_process = "/opt/bin/aws-credential-jupyterlab-vault" work\n')
    assert _marker().is_file()


def test_bare_old_names_stay_without_the_new_helper_on_path(home, monkeypatch):
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    git = home / ".gitconfig"
    git.write_text(OLD_GIT_LINE)
    text = "credential_process = aws-credential-jupyterlab-passkey work\n"
    aws = _aws_config(home, text)

    upgrade.migrate()

    assert git.read_text() == OLD_GIT_LINE
    assert aws.read_text() == text
    assert not _marker().exists()


def test_the_cli_first_call_keeps_bare_names_without_the_new_helper(home, monkeypatch):
    # The jupyterlab-vault entry point, `python -m` included, is the new CLI, but that
    # does not make its helper resolvable: a bare old name stays, the working alias
    # keeps answering, and the marker waits for a PATH-correct call.
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    git = home / ".gitconfig"
    git.write_text(OLD_GIT_LINE)
    monkeypatch.setattr(sys, "argv", ["jupyterlab-vault"])

    assert cli.main() == 2

    assert git.read_bytes() == OLD_GIT_LINE.encode()
    assert not _marker().exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a mode-000 file")
def test_a_read_only_config_never_fails_the_command(home, helpers, monkeypatch):
    path = home / ".gitconfig"
    path.write_text(OLD_GIT_LINE)
    path.chmod(0)
    monkeypatch.setenv("JUPYTERLAB_PASSKEY_GIT_IGNORE_VAULT", "1")
    try:
        assert gitcred.main(["get"]) == 0
    finally:
        path.chmod(0o600)
    assert path.read_text() == OLD_GIT_LINE
    assert not _marker().exists()


def test_the_legacy_entry_points_alias_the_new_mains():
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["scripts"]
    assert scripts["jupyterlab-vault"] == scripts["jupyterlab-passkey"]
    assert scripts["git-credential-jupyterlab-vault"] == \
        scripts["git-credential-jupyterlab-passkey"]
    assert scripts["aws-credential-jupyterlab-vault"] == \
        scripts["aws-credential-jupyterlab-passkey"]


def test_the_old_helper_mains_still_answer(home, monkeypatch):
    # Both names run these mains; the git one answers "no credential" and the aws one
    # prints its usage line.
    monkeypatch.setenv("JUPYTERLAB_PASSKEY_GIT_IGNORE_VAULT", "1")
    assert gitcred.main(["get"]) == 0
    assert awscred.main(["work", "extra"]) == 1


def test_the_migration_module_is_marked_deprecated():
    text = pathlib.Path(upgrade.__file__).read_text(encoding="utf-8")
    assert "Deprecated:" in text
    assert "one full release cycle" in text
    assert "removed in a future major version" in text
