"""The Playwright server helper must not touch a developer's real data."""

from __future__ import annotations

import importlib.util
import os
import re
import sqlite3
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("serve_web_e2e", _REPO / "scripts" / "serve_web_e2e.py")
assert _SPEC and _SPEC.loader
serve = importlib.util.module_from_spec(_SPEC)
sys.modules["serve_web_e2e"] = serve
_SPEC.loader.exec_module(serve)

_PATHS_SOURCE = (_REPO / "app" / "services" / "paths.py").read_text(encoding="utf-8")


def test_storage_keys_come_from_the_datapaths_source() -> None:
    keys = serve.storage_override_keys(_PATHS_SOURCE)
    mentioned = set(re.findall(r"PCAP_HUNTER_[A-Z0-9_]+", _PATHS_SOURCE))
    assert set(keys) == mentioned
    assert "PCAP_HUNTER_API_DB_PATH" in keys
    assert "PCAP_HUNTER_API_UPLOADS_DIR" in keys
    assert "PCAP_HUNTER_API_ARTIFACTS_DIR" in keys
    assert "PCAP_HUNTER_API_REPORTS_DIR" in keys
    assert "PCAP_HUNTER_REPORTS_DIR" in keys
    assert "PCAP_HUNTER_AGENT_SPOOL" in keys
    assert "PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE" in keys


def test_parent_storage_overrides_stay_inside_the_runtime_root(tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    outside = tmp_path / "real-deployment"
    outside.mkdir()
    parent = {key: str(outside / key) for key in serve.storage_override_keys(_PATHS_SOURCE)}
    parent["HOME"] = str(outside / "home")
    parent["PCAP_HUNTER_EGRESS_POLICY"] = "full"
    isolated = serve.isolated_environment(runtime, _PATHS_SOURCE, parent)

    for key in serve.storage_override_keys(_PATHS_SOURCE):
        if key == "PCAP_HUNTER_DATA_DIR":
            assert isolated[key] == str(runtime / "data")
        else:
            assert key not in isolated
    assert isolated["HOME"] == str(runtime / "home")
    assert isolated["PCAP_HUNTER_EGRESS_POLICY"] == "offline"

    from app.services.paths import DataPaths

    resolved = DataPaths.resolve(environ=isolated)
    data_root = (runtime / "data").resolve()
    assert resolved.root == data_root
    for name in (
        "cases_db",
        "api_keys_db",
        "uploads",
        "zeek",
        "carved",
        "reports",
        "osint_cache_db",
        "rdns_cache_db",
        "yara_rules",
        "agent_spool",
        "agent_input",
        "agent_output",
        "subscription_bridge_token",
    ):
        assert Path(getattr(resolved, name)).resolve().is_relative_to(data_root), name


def test_apply_removes_the_parent_database_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    poison = tmp_path / "real" / "cases.db"
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(poison))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "real-uploads"))
    monkeypatch.setenv("PCAP_HUNTER_API_ARTIFACTS_DIR", str(tmp_path / "real-carved"))
    monkeypatch.setenv("PCAP_HUNTER_API_REPORTS_DIR", str(tmp_path / "real-reports"))
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "legacy-reports"))
    pinned = ("PCAP_HUNTER_DATA_DIR", "HOME", "PCAP_HUNTER_EGRESS_POLICY", "PCAP_HUNTER_API_WORKERS")
    previous = {key: os.environ.get(key) for key in pinned}

    try:
        serve.apply_isolated_environment(runtime, _PATHS_SOURCE)

        assert "PCAP_HUNTER_API_DB_PATH" not in os.environ
        assert "PCAP_HUNTER_API_UPLOADS_DIR" not in os.environ
        assert "PCAP_HUNTER_API_ARTIFACTS_DIR" not in os.environ
        assert os.environ["PCAP_HUNTER_DATA_DIR"] == str(runtime / "data")
        from app.services.paths import DataPaths

        resolved = DataPaths.resolve()
        data_root = (runtime / "data").resolve()
        assert resolved.cases_db == data_root / "cases.db"
        assert resolved.uploads == data_root / "api_uploads"
        assert resolved.carved == data_root / "carved"
        assert resolved.reports == data_root / "reports"
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def test_isolated_copy_does_not_use_or_replace_worktree_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    static = repo / "app" / "web" / "static"
    static.mkdir(parents=True)
    (static / "old.js").write_text("developer bundle", encoding="utf-8")
    services = repo / "app" / "services"
    services.mkdir(parents=True)
    (services / "paths.py").write_text(_PATHS_SOURCE, encoding="utf-8")
    legacy = repo / "data"
    legacy.mkdir()
    database = legacy / "cases.db"
    with sqlite3.connect(database) as conn:
        conn.execute("CREATE TABLE cases (id TEXT)")
        conn.execute("INSERT INTO cases (id) VALUES ('live')")

    profile = repo / "config" / "detection-profiles"
    profile.mkdir(parents=True)
    (profile / "default.yaml").write_text("name: default\n", encoding="utf-8")
    dist = repo / "prototype-friendly-ui" / "dist" / "client"
    dist.mkdir(parents=True)
    (dist / "index.html").write_text("<html>bundle</html>", encoding="utf-8")
    runtime = tmp_path / "runtime"
    runtime.mkdir()

    serve.install_isolated_app(repo, runtime, dist / "index.html")

    assert (runtime / "app" / "web" / "static" / "index.html").read_text(encoding="utf-8") == "<html>bundle</html>"
    assert not (runtime / "app" / "web" / "static" / "old.js").exists()
    assert (runtime / "config" / "detection-profiles" / "default.yaml").read_text(encoding="utf-8") == "name: default\n"
    assert not (runtime / "data" / "cases.db").exists()
    assert (static / "old.js").read_text(encoding="utf-8") == "developer bundle"
    assert database.is_file()

    spec = importlib.util.spec_from_file_location("isolated_paths", runtime / "app" / "services" / "paths.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["isolated_paths"] = module
    spec.loader.exec_module(module)
    assert Path(module.__file__).resolve().parents[2] == runtime.resolve()

    env = serve.isolated_environment(
        runtime,
        _PATHS_SOURCE,
        {"PCAP_HUNTER_API_DB_PATH": str(database), "PCAP_HUNTER_DATA_DIR": str(legacy)},
    )
    monkeypatch.chdir(runtime)
    resolved = module.DataPaths.resolve(environ=env)
    resolved.assert_safe_database_locations()
    assert resolved.cases_db == (runtime / "data" / "cases.db").resolve()


def test_missing_bundle_exits_before_serving(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    with pytest.raises(SystemExit) as raised:
        serve.install_isolated_app(repo, runtime, tmp_path / "missing" / "index.html")
    assert raised.value.code == 1
    assert not (runtime / "app").exists()
