"""The first-call migration of the old credential-helper names.

Every test runs with HOME, XDG_CONFIG_HOME, XDG_STATE_HOME and AWS_CONFIG_FILE under
tmp_path - the conftest fixture does that for the whole suite - and with the new
helper binaries resolving from a temporary directory, so no real configuration is
read or written.
"""

import os
import pathlib
import stat
import tomllib

import pytest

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
\thelper = jupyterlab-vault
\thelper = cache --timeout=60
[Credential "https://example.com"]
\thelper = "jupyterlab-vault" # scoped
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

    assert path.read_text() == GIT_EXPECTED
    assert xdg.read_text() == "[credential]\nhelper=jupyterlab-vault\n"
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
credential_process = {helper} work
credential_process   =   "{helper}" work-two   # quoted
credential_process = jupyterlab-vault work-three
"""
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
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
    upgrade.migrate(from_cli=True)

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
    assert git.read_text() == "[credential]\n\thelper = jupyterlab-vault\n"
    assert aws.read_text() == (
        "credential_process = /opt/bin/aws-credential-jupyterlab-vault work\n")
    assert _marker().is_file()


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
