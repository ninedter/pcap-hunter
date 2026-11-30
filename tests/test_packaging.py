"""Contracts for the installable package and the optional legacy interface."""

from __future__ import annotations

import ast
import json
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

from app import __version__
from scripts import check_dependencies

ROOT = Path(__file__).resolve().parents[1]


def _locked_names(name: str) -> set[str]:
    return set(re.findall(r"^([a-z0-9-]+)==", (ROOT / name).read_text(), flags=re.MULTILINE))


def _public_callables(module: ModuleType) -> dict:
    return {
        name: value
        for name, value in vars(module).items()
        if not name.startswith("_") and callable(value) and getattr(value, "__module__", None) == module.__name__
    }


def test_chart_implementations_live_below_reports_with_legacy_reexports():
    from app.reports import charts, colors
    from app.ui import charts as legacy_charts
    from app.ui import colors as legacy_colors

    for shim, implementation in ((legacy_charts, charts), (legacy_colors, colors)):
        implemented = _public_callables(implementation)
        assert {name: value for name, value in vars(shim).items() if not name.startswith("_") and callable(value)} == (
            implemented
        )
        assert {name for name in shim.__all__ if callable(getattr(shim, name))} == implemented.keys()
    assert legacy_colors.SEVERITY_COLORS is colors.SEVERITY_COLORS


def test_legacy_entry_points_chart_imports_resolve():
    source = ROOT / "app/main.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imports = [node for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == "app.ui.charts"]
    assert imports
    exec(compile(ast.Module(body=imports, type_ignores=[]), str(source), "exec"), {})


def test_runtime_lock_excludes_legacy_only_packages_and_test_lock_keeps_them():
    runtime = _locked_names("requirements.lock")
    test = _locked_names("requirements-test.lock")
    for package in ("streamlit", "altair", "pyarrow", "pydeck"):
        assert package not in runtime
        assert package in test
    assert "streamlit>=1.66.1,<2" in (ROOT / "requirements-legacy.txt").read_text()


def test_project_metadata_sources_dependencies_and_version_from_app():
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text())
    project = metadata["project"]
    dynamic = metadata["tool"]["setuptools"]["dynamic"]

    assert project["name"] == "pcap-hunter"
    assert project["requires-python"].startswith(">=3.13")
    assert set(project["dynamic"]) == {"version", "dependencies", "optional-dependencies"}
    assert dynamic["version"] == {"attr": "app.__version__"}
    assert dynamic["dependencies"] == {"file": ["requirements-runtime.txt"]}
    assert dynamic["optional-dependencies"]["legacy"] == {"file": ["requirements-legacy.txt"]}
    assert dynamic["optional-dependencies"]["dev"] == {"file": ["requirements-dev.txt", "requirements-legacy.txt"]}
    assert project["scripts"]["pcap-hunter"] == "app.cli:main"
    assert metadata["tool"]["pytest"]["ini_options"]["pythonpath"] == ["."]
    assert metadata["tool"]["ruff"]["target-version"] == "py313"

    assert json.loads((ROOT / "prototype-friendly-ui/package.json").read_text())["version"] == __version__


@pytest.mark.parametrize("path", ["README.md", "docs/zh-TW/README.md"])
def test_readme_version_badge_matches_app(path):
    readme = (ROOT / path).read_text(encoding="utf-8")
    assert f"[![Version: v{__version__}](https://img.shields.io/badge/version-v{__version__}-" in readme


def test_api_documentation_version_matches_app():
    docs = (ROOT / "docs/API.md").read_text(encoding="utf-8")
    assert f"| **API version** | `{__version__}` |" in docs


def test_newest_released_changelog_version_matches_app():
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", changelog, flags=re.MULTILINE)
    assert versions and versions[0] == __version__


def test_frontend_lock_versions_match_app():
    lock = json.loads((ROOT / "prototype-friendly-ui/package-lock.json").read_text())
    assert lock["version"] == lock["packages"][""]["version"] == __version__


def test_package_data_includes_runtime_and_legacy_assets():
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text())
    package_data = metadata["tool"]["setuptools"]["package-data"]

    for package, filename in (
        ("app", "assets/world_cities.json"),
        ("app", "assets/topojson/world_110m.json"),
        ("app", "static/logo-256.png"),
        ("app.ui", "friendly_theme.css"),
    ):
        directory = ROOT.joinpath(*package.split("."))
        included = {path for pattern in package_data.get(package, []) for path in directory.glob(pattern)}
        assert directory / filename in included


def test_doctor_reports_missing_streamlit_as_optional(monkeypatch):
    check_package = check_dependencies.check_python_package
    monkeypatch.setattr(
        check_dependencies,
        "check_python_package",
        lambda name: (False, None) if name == "streamlit" else check_package(name),
    )
    result = check_dependencies.run_checks()
    assert {"name": "streamlit", "required": False, "installed": False, "version": None} in result["python_packages"]
    assert "python:streamlit" not in result["missing_required"]


@pytest.mark.skipif(shutil.which("make") is None, reason="make is required to exercise the legacy target")
def test_make_run_explains_how_to_install_missing_streamlit():
    result = subprocess.run(
        ["make", "-o", "check-deps", "run", f"PYTHON={shlex.quote(sys.executable)} -S"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "pip install -r requirements-legacy.txt" in result.stderr


def test_legacy_requirement_participates_in_lock_check_and_dev_install():
    makefile = (ROOT / "Makefile").read_text()
    assert "requirements-legacy.txt" in makefile
    assert "requirements-legacy.txt -o requirements-test.lock" in makefile
    assert "-r requirements-legacy.txt" in (ROOT / "requirements.txt").read_text()


def test_runtime_image_and_checker_reject_streamlit():
    dockerfile = (ROOT / "Dockerfile").read_text()
    runtime = dockerfile.split("FROM os-base AS runtime-base", 1)[1].split("FROM runtime AS test", 1)[0]
    assert "COPY .streamlit/" not in runtime
    assert "STREAMLIT_BROWSER_GATHER_USAGE_STATS" not in runtime
    assert "verify_runtime.py" in runtime
    assert "streamlit" in (ROOT / "docker/verify_runtime.py").read_text()
