"""The Playwright server helper must not touch a developer's real data."""

from __future__ import annotations

import importlib.util
import os
import re
import socket
import sqlite3
import sys
from contextlib import closing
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
    parent["PCAP_HUNTER_CAPTURE_EXECUTION"] = "container"
    parent["PCAP_HUNTER_JOBS_MODE"] = "external"
    isolated = serve.isolated_environment(runtime, _PATHS_SOURCE, parent)

    for key in serve.storage_override_keys(_PATHS_SOURCE):
        if key == "PCAP_HUNTER_DATA_DIR":
            assert isolated[key] == str(runtime / "data")
        else:
            assert key not in isolated
    assert isolated["HOME"] == str(runtime / "home")
    assert isolated["PCAP_HUNTER_EGRESS_POLICY"] == "offline"
    assert isolated["PCAP_HUNTER_CAPTURE_EXECUTION"] == "in-process"
    assert isolated["PCAP_HUNTER_JOBS_MODE"] == "in-process"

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
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    monkeypatch.setenv("PCAP_HUNTER_JOBS_MODE", "external")
    pinned = ("PCAP_HUNTER_DATA_DIR", "HOME", "USERPROFILE", "PCAP_HUNTER_EGRESS_POLICY", "PCAP_HUNTER_API_WORKERS")
    previous = {key: os.environ.get(key) for key in pinned}

    try:
        serve.apply_isolated_environment(runtime, _PATHS_SOURCE)

        assert "PCAP_HUNTER_API_DB_PATH" not in os.environ
        assert "PCAP_HUNTER_API_UPLOADS_DIR" not in os.environ
        assert "PCAP_HUNTER_API_ARTIFACTS_DIR" not in os.environ
        assert os.environ["PCAP_HUNTER_DATA_DIR"] == str(runtime / "data")
        assert os.environ["PCAP_HUNTER_CAPTURE_EXECUTION"] == "in-process"
        assert os.environ["PCAP_HUNTER_JOBS_MODE"] == "in-process"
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


def test_config_manager_uses_a_fresh_key_inside_the_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.utils.config_manager import ConfigManager

    runtime = tmp_path / "runtime"
    runtime.mkdir()
    real_key = tmp_path / "deployment" / "config.key"
    monkeypatch.setenv("PCAP_HUNTER_CONFIG_KEY_FILE", str(real_key))
    monkeypatch.setenv("PCAP_HUNTER_CONFIG_KEY", "deliberately-invalid-deployment-key")

    isolated = serve.isolated_environment(runtime, _PATHS_SOURCE)
    assert "PCAP_HUNTER_CONFIG_KEY_FILE" not in isolated
    assert "PCAP_HUNTER_CONFIG_KEY" not in isolated

    # Preserve the test process environment even if applying the smoke environment fails.
    with pytest.MonkeyPatch.context() as restore:
        changed_keys = set(serve.storage_override_keys(_PATHS_SOURCE)) | {
            "HOME",
            "PCAP_HUNTER_API_WORKERS",
            "PCAP_HUNTER_CAPTURE_EXECUTION",
            "PCAP_HUNTER_CONFIG_KEY",
            "PCAP_HUNTER_CONFIG_KEY_FILE",
            "PCAP_HUNTER_EGRESS_POLICY",
            "PCAP_HUNTER_JOBS_MODE",
            "USERPROFILE",
        }
        for key in changed_keys:
            if key in os.environ:
                restore.setenv(key, os.environ[key])
            else:
                restore.setenv(key, "value to restore")
                restore.delenv(key)
        serve.apply_isolated_environment(runtime, _PATHS_SOURCE)

        manager = ConfigManager()
        assert manager.key_path.is_relative_to(runtime / "home")
        assert manager.key_path.is_file()
        assert not real_key.parent.exists()


def test_startup_failure_cleans_only_the_fresh_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    deployment = tmp_path / "deployment"
    evidence = deployment / "data" / "cases.db"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("keep existing case", encoding="utf-8")
    monkeypatch.setenv("PCAP_HUNTER_E2E_ROOT", str(deployment))
    monkeypatch.setattr(serve, "apply_isolated_environment", lambda *_: None)
    runtimes: list[Path] = []

    def fail_after_copy(_repo: Path, runtime: Path, _index: Path) -> None:
        runtimes.append(runtime)
        assert runtime.parent == deployment.resolve()
        assert list(runtime.iterdir()) == []
        (runtime / "partial").touch()
        raise RuntimeError("copy failed")

    monkeypatch.setattr(serve, "install_isolated_app", fail_after_copy)
    with pytest.raises(RuntimeError, match="copy failed"):
        serve.main()

    assert len(runtimes) == 1
    assert not runtimes[0].exists()
    assert list(deployment.iterdir()) == [evidence.parent]
    assert evidence.read_text(encoding="utf-8") == "keep existing case"


def test_install_rejects_a_populated_runtime_without_removing_anything(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    index = repo / "dist" / "index.html"
    index.parent.mkdir()
    index.write_text("<html>bundle</html>", encoding="utf-8")
    runtime = tmp_path / "runtime"
    existing_files = [runtime / "app" / "developer.py", runtime / "data" / "cases.db"]
    for existing in existing_files:
        existing.parent.mkdir(parents=True)
        existing.write_text("preserve", encoding="utf-8")

    with pytest.raises(FileExistsError, match="empty"):
        serve.install_isolated_app(repo, runtime, index)

    assert all(existing.read_text(encoding="utf-8") == "preserve" for existing in existing_files)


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
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("CREATE TABLE cases (id TEXT)")
        conn.execute("INSERT INTO cases (id) VALUES ('live')")

    profile = repo / "config" / "detection-profiles"
    profile.mkdir(parents=True)
    (profile / "default.yaml").write_text("name: default\n", encoding="utf-8")
    bundle_path = Path("web/dist/client/index.html")
    dist = repo / bundle_path.parent
    dist.mkdir(parents=True)
    (dist / "index.html").write_text("<html>bundle</html>", encoding="utf-8")
    runtime = tmp_path / "runtime"
    runtime.mkdir()

    serve.install_isolated_app(repo, runtime)

    assert _REPO / bundle_path == serve._DIST_INDEX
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


def test_preferred_port_stays_bound_and_a_second_server_falls_back() -> None:
    with serve.bind_loopback_socket(None) as probe:
        preferred = probe.getsockname()[1]

    with serve.bind_loopback_socket(str(preferred)) as first:
        assert first.getsockname() == ("127.0.0.1", preferred)
        with serve.bind_loopback_socket(str(preferred)) as second:
            alternate = second.getsockname()[1]
            assert second.getsockname()[0] == "127.0.0.1"
            assert alternate != preferred
            for port in (preferred, alternate):
                with socket.socket() as competing_socket, pytest.raises(OSError):
                    competing_socket.bind(("127.0.0.1", port))

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", preferred))
