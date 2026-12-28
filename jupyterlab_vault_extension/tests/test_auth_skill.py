"""The shipped aws-authentication skill and the home entry point (ACC-SKILL-537 to 542).

The skill ships in the wheel through shared-data next to the vault skill, tells agents to
use the extension Authentication tab and `jupyterlab-vault auth`, keeps the description
triggers, and no longer starts a standalone bridge server. The home copy stays an entry
point that points at the wheel-shipped skill.
"""

import pathlib
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
SKILL_DIR = ROOT / ".agents" / "skills" / "aws-authentication"
SHIPPED_SKILL = SKILL_DIR / "SKILL.md"
REFERENCES = SKILL_DIR / "references"
SCRIPTS = SKILL_DIR / "scripts"
PYPROJECT = ROOT / "pyproject.toml"
# Captured at import, before the autouse HOME fixture points HOME at a temporary directory.
HOME_SKILL = pathlib.Path.home() / ".agents" / "skills" / "aws-authentication" / "SKILL.md"

REQUIRED_NAMES = (
    "jupyterlab-vault auth",
    "Authentication tab",
    "Open authentication",
    "Open AWS bridge",
    "Open SAML bridge",
    "Open OAuth bridge",
    "/jupyterlab-vault-extension/auth/",
    "auth/page?view=",
)

PRESERVED_TRIGGERS = (
    "ExpiredToken",
    "has no valid session",
    "missing credentials",
    "AWS portal to lab",
    "AWS SAML to lab",
    "auto-renew",
    "azlogin",
    "codex login",
    "claude login",
    "SAMLResponse",
    "OAuth localhost callback",
    # The rest of the existing description stays too.
    "AWS Authentication Bridge",
    "Azure SAML passkey",
    "IAM Identity Center access portal tokens",
    "static passkey-vault keys",
    "azlogin password plus phone MFA",
    "AWS login page",
    "adding, configuring, renaming, removing or renewing an AWS profile",
    "reading or copying cached credentials",
    "access portal token or session",
    "access portal session ended",
    "assume-role-with-saml",
    "Azure passkey screen",
    "token cache",
    "OAuth and SAML relay",
)

BANNED = (
    "127.0.0.1:8765",
    "proxy/8765",
    "pgrep",
    "setsid",
    "nohup",
    "--port 8765",
    "8765",
)


def _description(text):
    return next(line[len("description: "):] for line in text.splitlines()
                if line.startswith("description: "))


def _skill_texts():
    return [SHIPPED_SKILL, *sorted(REFERENCES.glob("*.md"))]


def test_wheel_shared_data_maps_the_auth_skill_beside_the_vault_skill():
    data = tomllib.loads(PYPROJECT.read_text())
    mapping = data["tool"]["hatch"]["build"]["targets"]["wheel"]["shared-data"]
    assert mapping[".agents/skills/aws-authentication"] == (
        "share/jupyter/agents/skills/aws-authentication")
    assert mapping[".agents/skills/jupyterlab-vault-extension"] == (
        "share/jupyter/agents/skills/jupyterlab-vault-extension")
    # ACC-SKILL-537: SKILL.md, references and scripts ship intact.
    assert SHIPPED_SKILL.is_file()
    assert sorted(p.name for p in REFERENCES.glob("*.md"))
    assert all((SCRIPTS / name).is_file() for name in (
        "auth-relay-browser", "aws-credential-vault", "aws-session-credential-vault"))


def test_shipped_skill_folder_has_no_source_or_old_server_code():
    assert not (SKILL_DIR / "src").exists()
    assert not list(SKILL_DIR.rglob("*.py"))
    assert not (SKILL_DIR / "tests").exists()
    assert not (SKILL_DIR / "pyproject.toml").exists()


def test_shipped_skill_names_the_cli_tab_commands_and_routes():
    text = SHIPPED_SKILL.read_text()
    assert "name: aws-authentication\n" in text
    for name in REQUIRED_NAMES:
        assert name in text, name
    assert "vault panel authentication button" in text
    assert "shield with checkmark" in text
    assert "relay views" in text
    assert "no manual bridge start" in text
    assert "no standalone bridge server" in text
    assert "authentication bridge" in text
    assert "10 minutes without use" in text
    assert "turns it back on" in text


def test_shipped_skill_description_keeps_every_trigger():
    description = _description(SHIPPED_SKILL.read_text())
    for trigger in PRESERVED_TRIGGERS:
        assert trigger in description, trigger


def test_shipped_skill_and_references_have_no_manual_start_or_old_addresses():
    for path in _skill_texts():
        text = path.read_text()
        for banned in BANNED:
            assert banned not in text, f"{banned} in {path}"
    text = SHIPPED_SKILL.read_text()
    assert "jupyterlab-vault auth" in text
    assert "Authentication tab" in text
    assert "Open authentication" in text


def test_references_describe_auth_routes_authentication_tab_and_relay_views():
    files = sorted(REFERENCES.glob("*.md"))
    assert files
    joined = ""
    for path in files:
        text = path.read_text()
        joined += text
        assert "/jupyterlab-vault-extension/auth/" in text, path
        assert "Authentication tab" in text, path
    for old in ("aws_login_bridge.py", "auth_relay.py", "src/aws_auth_bridge"):
        assert old not in joined, old
    assert "Generic SAML bridge" in joined
    assert "Generic OAuth bridge" in joined
    assert "relay views" in joined.lower()
    assert "jupyterlab-vault auth" in joined
    assert "relay run" in joined


def test_home_skill_entry_point_points_to_the_shipped_skill_when_present():
    # ACC-SKILL-538: the home copy stays an entry point; checked only when installed.
    if not HOME_SKILL.is_file():
        return
    text = HOME_SKILL.read_text()
    assert "share/jupyter/agents/skills/aws-authentication" in text
    assert ".agents/skills/aws-authentication" in text
    assert "jupyterlab-vault auth" in text
    assert "Authentication tab" in text
    assert "name: aws-authentication\n" in text
    description = _description(text)
    for trigger in PRESERVED_TRIGGERS:
        assert trigger in description, trigger
    for banned in BANNED:
        assert banned not in text, banned
