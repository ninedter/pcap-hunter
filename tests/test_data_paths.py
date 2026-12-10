"""Data-root and legacy-location contracts for every application-owned path."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from app.services.paths import DataPaths, DataRootMigrationRequired


def test_data_paths_follow_one_root_and_existing_overrides(tmp_path):
    root = tmp_path / "new-root"
    outside = tmp_path / "shared.db"
    paths = DataPaths.resolve(
        root=root,
        environ={
            "PCAP_HUNTER_API_DB_PATH": str(outside),
            "PCAP_HUNTER_API_UPLOADS_DIR": str(tmp_path / "api-upload-override"),
            "PCAP_HUNTER_API_ARTIFACTS_DIR": str(tmp_path / "carve-override"),
            "PCAP_HUNTER_API_REPORTS_DIR": str(tmp_path / "report-override"),
            "PCAP_HUNTER_AGENT_INPUT": str(tmp_path / "agent-input-override"),
            "PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE": str(tmp_path / "private-token"),
        },
    )

    assert paths.root == root.resolve()
    assert paths.cases_db == paths.api_keys_db == outside.resolve()
    assert paths.uploads == (tmp_path / "api-upload-override").resolve()
    assert paths.carved == (tmp_path / "carve-override").resolve()
    assert paths.reports == (tmp_path / "report-override").resolve()
    assert paths.agent_input == (tmp_path / "agent-input-override").resolve()
    assert paths.agent_output == (root / "agent-spool" / "results").resolve()
    assert paths.subscription_bridge_token == (tmp_path / "private-token").resolve()
    assert paths.zeek_run("case_1234") == (root / "zeek" / "case_1234").resolve()
    assert paths.carved_run("case_1234") == (tmp_path / "carve-override" / "case_1234").resolve()


def test_default_data_root_tracks_the_working_directory(tmp_path, monkeypatch):
    working_dir = tmp_path / "operator"
    working_dir.mkdir()
    monkeypatch.chdir(working_dir)
    paths = DataPaths.resolve(environ={})
    assert paths.root == (working_dir / "data").resolve()
    assert paths.uploads == paths.root / "api_uploads"
    assert paths.cases_db == paths.root / "cases.db"


@pytest.mark.parametrize("custom_root", [False, True])
def test_config_aliases_match_the_resolver_from_another_working_directory(tmp_path, custom_root):
    working_dir = tmp_path / "operator"
    working_dir.mkdir()
    root = tmp_path / "custom-data" if custom_root else working_dir / "data"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    if custom_root:
        env["PCAP_HUNTER_DATA_DIR"] = str(root)
    else:
        env.pop("PCAP_HUNTER_DATA_DIR", None)
    env.pop("PCAP_HUNTER_API_ARTIFACTS_DIR", None)
    script = (
        "import json; from app import config as C; from app.services.paths import DataPaths; "
        "p=DataPaths.resolve(); print(json.dumps([str(C.DATA_DIR), str(C.ZEEK_DIR), "
        "str(C.CARVE_DIR), str(C.ALLOWED_PCAP_DIRS[0]), str(p.root), str(p.zeek), str(p.carved)]))"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=working_dir, env=env, capture_output=True, text=True, check=True
    )
    data_dir, zeek_dir, carve_dir, allowed_dir, path_root, path_zeek, path_carved = json.loads(result.stdout)
    assert data_dir == path_root == allowed_dir == str(root.resolve())
    assert zeek_dir == path_zeek == str((root / "zeek").resolve())
    assert carve_dir == path_carved == str((root / "carved").resolve())


@pytest.mark.parametrize("run_id", ["../outside", "a/b", "..", ".", ""])
def test_run_paths_reject_traversal(tmp_path, run_id):
    paths = DataPaths.resolve(root=tmp_path, environ={})
    with pytest.raises(ValueError, match="run_id"):
        paths.zeek_run(run_id)


def test_derived_path_cannot_follow_symlink_outside_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "zeek").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="zeek"):
        DataPaths.resolve(root=root, environ={})


def test_custom_root_with_populated_legacy_db_requires_migration(tmp_path):
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    with closing(sqlite3.connect(legacy / "cases.db")) as conn, conn:
        conn.execute("CREATE TABLE cases (id TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO cases (id) VALUES ('saved-case')")
    paths = DataPaths.resolve(root=tmp_path / "new", environ={"PCAP_HUNTER_DATA_DIR": str(tmp_path / "new")})

    with pytest.raises(DataRootMigrationRequired) as exc:
        paths.assert_safe_database_locations(legacy_root=legacy)
    message = str(exc.value)
    assert str(legacy / "cases.db") in message
    assert str(paths.cases_db) in message
    assert "SQLite backup" in message
    assert not paths.cases_db.exists()


def test_custom_root_allows_explicit_combined_db_path(tmp_path):
    paths = DataPaths.resolve(
        root=tmp_path / "new",
        environ={"PCAP_HUNTER_DATA_DIR": str(tmp_path / "new"), "PCAP_HUNTER_API_DB_PATH": str(tmp_path / "db")},
    )
    paths.assert_safe_database_locations(legacy_root=tmp_path / "legacy")


def test_populated_legacy_cache_is_not_silently_abandoned(tmp_path):
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    with closing(sqlite3.connect(legacy / "osint_cache.db")) as conn, conn:
        conn.execute("CREATE TABLE osint_cache (indicator TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO osint_cache (indicator) VALUES ('example.org')")
    paths = DataPaths.resolve(root=tmp_path / "new", environ={})
    with pytest.raises(DataRootMigrationRequired, match="osint_cache.db"):
        paths.assert_safe_database_locations(legacy_root=legacy)


def test_custom_root_checks_a_cache_written_relative_to_the_working_directory(tmp_path, monkeypatch):
    from app.services import paths as paths_module

    checkout_data = tmp_path / "checkout" / "data"
    checkout_data.mkdir(parents=True)
    working_dir = tmp_path / "operator"
    working_cache = working_dir / "data"
    working_cache.mkdir(parents=True)
    with closing(sqlite3.connect(working_cache / "rdns_cache.db")) as conn, conn:
        conn.execute("CREATE TABLE rdns_cache (address TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO rdns_cache (address) VALUES ('192.0.2.1')")
    monkeypatch.setattr(paths_module, "_PROJECT_DATA", checkout_data)
    monkeypatch.chdir(working_dir)
    paths = DataPaths.resolve(root=tmp_path / "new", environ={})

    with pytest.raises(DataRootMigrationRequired, match="rdns_cache.db"):
        paths.assert_safe_database_locations()


def test_existing_legacy_directories_are_discoverable(tmp_path):
    legacy = tmp_path / "legacy"
    (legacy / "api_uploads").mkdir(parents=True)
    (legacy / "carved").mkdir()
    paths = DataPaths.resolve(root=tmp_path / "new", environ={})
    found = paths.legacy_locations(legacy_root=legacy)
    assert found == {
        "uploads": Path(legacy / "api_uploads").resolve(),
        "carved": Path(legacy / "carved").resolve(),
    }


def test_legacy_locations_include_cwd_data_with_a_custom_root(tmp_path, monkeypatch):
    from app.services import paths as paths_module

    checkout_data = tmp_path / "checkout" / "data"
    checkout_data.mkdir(parents=True)
    working_dir = tmp_path / "operator"
    old_uploads = working_dir / "data" / "api_uploads"
    old_uploads.mkdir(parents=True)
    monkeypatch.setattr(paths_module, "_PROJECT_DATA", checkout_data)
    monkeypatch.chdir(working_dir)

    paths = DataPaths.resolve(root=tmp_path / "custom", environ={})
    assert paths.legacy_locations()["uploads"] == old_uploads.resolve()


def test_api_upload_path_uses_cwd_data_when_no_root_override(tmp_path, monkeypatch):
    from app.api.routers.pcaps import _uploads_dir

    working_dir = tmp_path / "operator"
    working_dir.mkdir()
    monkeypatch.chdir(working_dir)
    monkeypatch.delenv("PCAP_HUNTER_DATA_DIR", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_API_UPLOADS_DIR", raising=False)
    assert _uploads_dir() == (working_dir / "data" / "api_uploads").resolve()


def test_api_dependencies_use_custom_root_for_both_databases(tmp_path, monkeypatch):
    # Run from an empty cwd so a developer checkout's real ./data is never treated as the legacy data root.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("app.services.paths._PROJECT_DATA", tmp_path / "no-legacy-data")
    from app.api import deps
    from app.services import paths as paths_module

    monkeypatch.setattr(paths_module, "_PROJECT_DATA", tmp_path / "old")
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "new"))
    monkeypatch.delenv("PCAP_HUNTER_API_DB_PATH", raising=False)
    deps.get_repo.cache_clear()
    deps.get_key_repo.cache_clear()
    try:
        assert deps.get_repo()._db_path.resolve() == (tmp_path / "new" / "cases.db").resolve()
        assert deps.get_key_repo()._db_path.resolve() == (tmp_path / "new" / "api_keys.db").resolve()
    finally:
        deps.get_repo.cache_clear()
        deps.get_key_repo.cache_clear()


def test_bridge_token_uses_custom_root_and_cli_override(tmp_path, monkeypatch):
    from app.llm import subscription_bridge

    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    seen = []

    class Server:
        server_address = ("127.0.0.1", 28765)

        def serve_forever(self):
            return None

        def server_close(self):
            return None

    def fake_server(host, port, token):
        seen.append((host, port, token))
        return Server()

    monkeypatch.setattr(subscription_bridge, "make_server", fake_server)
    assert subscription_bridge.main([]) == 0
    default_token = tmp_path / "data" / ".subscription-bridge-token"
    assert default_token.exists()
    assert default_token.stat().st_mode & 0o777 == 0o600

    override = tmp_path / "override" / "bridge-token"
    assert subscription_bridge.main(["--token-file", str(override)]) == 0
    assert override.exists()
    assert override.stat().st_mode & 0o777 == 0o600
    assert len(seen) == 2


def test_bridge_token_existing_file_is_private_and_symlink_is_rejected(tmp_path):
    from app.llm.subscription_bridge import ensure_token

    token = tmp_path / "token"
    token.write_text("existing-secret\n", encoding="utf-8")
    token.chmod(0o644)
    assert ensure_token(token) == "existing-secret"
    assert token.stat().st_mode & 0o777 == 0o600

    token.chmod(0o400)
    assert ensure_token(token) == "existing-secret"

    link = tmp_path / "link"
    link.symlink_to(token)
    with pytest.raises(ValueError, match="symlink"):
        ensure_token(link)


@pytest.mark.parametrize("override", [False, True])
def test_bridge_main_rejects_token_symlink_from_default_and_env_paths(tmp_path, monkeypatch, override):
    from app.llm import subscription_bridge

    root = tmp_path / "data"
    root.mkdir()
    target = root / "target-token"
    target.write_text("existing-token\n", encoding="utf-8")
    target.chmod(0o644)
    link = tmp_path / "override-token" if override else root / ".subscription-bridge-token"
    link.symlink_to(target)
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(root))
    if override:
        monkeypatch.setenv("PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE", str(link))
    else:
        monkeypatch.delenv("PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE", raising=False)

    class Server:
        server_address = ("127.0.0.1", 28765)

        def serve_forever(self):
            return None

        def server_close(self):
            return None

    monkeypatch.setattr(subscription_bridge, "make_server", lambda host, port, token: Server())
    with pytest.raises(ValueError, match="symlink"):
        subscription_bridge.main([])
    assert target.stat().st_mode & 0o777 == 0o644


def test_bridge_transport_reads_token_from_current_data_root(tmp_path, monkeypatch):
    from app.llm import subscription

    root = tmp_path / "current"
    root.mkdir()
    (root / ".subscription-bridge-token").write_text("current-token\n", encoding="utf-8")
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(root))
    monkeypatch.delenv(subscription.BRIDGE_TOKEN_ENV, raising=False)
    monkeypatch.delenv(subscription.BRIDGE_TOKEN_FILE_ENV, raising=False)

    assert subscription.bridge_token() == "current-token"


@pytest.mark.skipif(not os.path.isdir("/dev/fd"), reason="needs /dev/fd to count descriptors")
def test_inspecting_a_legacy_database_closes_it(tmp_path):
    import gc

    from app.services.paths import _has_rows

    database = tmp_path / "cases.db"
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("CREATE TABLE cases (id TEXT)")
        conn.execute("INSERT INTO cases VALUES ('case-001')")
    conn.close()
    # An unclosed connection sits in a reference cycle; with collection paused it keeps its descriptor.
    was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        before = len(os.listdir("/dev/fd"))
        for _ in range(20):
            assert _has_rows(database, ("cases",))
        after = len(os.listdir("/dev/fd"))
    finally:
        if was_enabled:
            gc.enable()
    assert after == before
