"""Each lockfile names the package its manifest names, after the 2026-12-01 rename.

The lockfiles are generated, so a manifest rename that skips a regeneration leaves the
old name in package-lock.json's root entry, uv.lock's editable root package or
ui-tests/yarn.lock's workspace entry.
"""
import json
import pathlib
import re
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_the_npm_lockfile_names_the_package_json_package():
    name = json.loads((ROOT / "package.json").read_text())["name"]
    lock = json.loads((ROOT / "package-lock.json").read_text())
    assert lock["name"] == name
    assert lock["packages"][""]["name"] == name


def test_the_uv_lockfile_names_the_pyproject_package():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["name"]
    normal = re.sub(r"[-_.]+", "-", project).lower()  # PEP 503 name normalisation
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    editable = [package["name"] for package in lock["package"]
                if package.get("source") == {"editable": "."}]
    assert editable == [normal]


def test_the_ui_tests_lockfile_names_the_ui_tests_package():
    name = json.loads((ROOT / "ui-tests" / "package.json").read_text())["name"]
    text = (ROOT / "ui-tests" / "yarn.lock").read_text()
    assert f'"{name}@workspace:.":' in text
    assert f'resolution: "{name}@workspace:."' in text
