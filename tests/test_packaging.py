"""Contracts for the installable package and the optional legacy interface."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from app import __version__

ROOT = Path(__file__).resolve().parents[1]


def _locked_names(name: str) -> set[str]:
    return set(re.findall(r"^([a-z0-9-]+)==", (ROOT / name).read_text(), flags=re.MULTILINE))


def test_chart_implementations_live_below_reports_with_legacy_reexports():
    from app.reports import charts, colors
    from app.ui import charts as legacy_charts
    from app.ui import colors as legacy_colors

    assert legacy_charts.plot_flow_timeline is charts.plot_flow_timeline
    assert legacy_charts.plot_world_map is charts.plot_world_map
    assert legacy_colors.severity_color is colors.severity_color
    assert legacy_colors.SEVERITY_COLORS is colors.SEVERITY_COLORS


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
    assert dynamic["optional-dependencies"]["dev"] == {"file": ["requirements-dev.txt"]}
    assert project["scripts"]["pcap-hunter"] == "app.cli:main"
    assert metadata["tool"]["pytest"]["ini_options"]["pythonpath"] == ["."]
    assert metadata["tool"]["ruff"]["target-version"] == "py313"

    # Historical changelog entries stay historical; current release surfaces
    # are checked against the one Python source during every test run.
    assert json.loads((ROOT / "prototype-friendly-ui/package.json").read_text())["version"] == __version__
    assert f"[![Version: v{__version__}]" in (ROOT / "README.md").read_text()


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
