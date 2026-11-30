"""Migration regressions for legacy, concurrent, and failed startup."""

from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from app.api.key_repository import KeyRepository
from app.database import migrations
from app.database.migrations import UnsupportedSchemaVersion
from app.database.repository import CaseRepository


def _version(path):
    with sqlite3.connect(path) as conn:
        return conn.execute("PRAGMA user_version").fetchone()[0]


def test_new_and_partial_legacy_case_schema_are_upgraded(tmp_path):
    fresh = tmp_path / "fresh.db"
    CaseRepository(str(fresh))
    assert _version(fresh) == 3
    assert _version(fresh) == _version(tmp_path / "fresh.db")

    legacy = tmp_path / "legacy.db"
    with sqlite3.connect(legacy) as conn:
        conn.execute("CREATE TABLE cases (id TEXT PRIMARY KEY, title TEXT NOT NULL)")
        conn.execute("INSERT INTO cases VALUES ('old', 'kept')")
        conn.execute("CREATE TABLE analyses (id TEXT PRIMARY KEY, case_id TEXT, pcap_path TEXT NOT NULL)")
        conn.execute(
            "CREATE TABLE jobs (id TEXT PRIMARY KEY, case_id TEXT, pcap_path TEXT NOT NULL, options_json TEXT)"
        )
        conn.executemany(
            "INSERT INTO jobs (id,case_id,pcap_path,options_json) VALUES (?,?,?,?)",
            [
                ("agent", "old", "x.pcap", json.dumps({"_agent_id": "a1"})),
                ("report", "old", "x.pcap", json.dumps({"_job_type": "llm_report"})),
                ("broken", "old", "x.pcap", "{"),
            ],
        )
    migrated = CaseRepository(str(legacy))
    with migrated._get_conn() as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT title FROM cases WHERE id='old'").fetchone()[0] == "kept"
        assert dict(conn.execute("SELECT id,kind FROM jobs")) == {
            "agent": "agent_analysis",
            "report": "llm_report",
            "broken": "unknown",
        }
        assert {r[1] for r in conn.execute("PRAGMA table_info(analyses)")} >= {
            "correlations_json",
            "attack_timeline_json",
        }
    assert _version(legacy) == 3


def test_simultaneous_migrators_serialize_and_future_version_rejects(tmp_path):
    path = tmp_path / "cases.db"
    with ThreadPoolExecutor(max_workers=2) as pool:
        ids = list(pool.map(lambda _: CaseRepository(str(path))._db_path, range(2)))
    assert ids == [path, path]
    assert _version(path) == 3
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA user_version=999")
    with pytest.raises(UnsupportedSchemaVersion):
        CaseRepository(str(path))
    assert _version(path) == 999


def test_combined_path_promotes_existing_case_database(tmp_path):
    path = tmp_path / "combined.db"
    CaseRepository(str(path))
    KeyRepository(str(path))
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == "combined"
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='api_keys'").fetchone()


def test_simultaneous_case_and_key_startup_promotes_to_combined(tmp_path):
    path = tmp_path / "shared.db"
    with ThreadPoolExecutor(max_workers=2) as pool:
        cases = pool.submit(CaseRepository, str(path))
        keys = pool.submit(KeyRepository, str(path))
        assert cases.result()._db_path == keys.result()._db_path == path
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == "combined"
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='agent_cancelled_job_no_analysis'").fetchone()
    assert _version(path) == 3


def test_api_shared_path_initializes_combined_schema_before_key_repo(tmp_path, monkeypatch):
    path = tmp_path / "api.db"
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(path))
    CaseRepository(str(path))
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == "combined"
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='api_keys'").fetchone()


def test_partial_legacy_key_schema_is_added_without_losing_key(tmp_path):
    path = tmp_path / "keys.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE api_keys (id TEXT PRIMARY KEY, key_hash TEXT UNIQUE, key_prefix TEXT, name TEXT)")
        conn.execute("INSERT INTO api_keys VALUES ('k1','hash','prefix','name')")
    repo = KeyRepository(str(path))
    with repo._get_conn() as conn:
        assert tuple(conn.execute("SELECT name,scope FROM api_keys WHERE id='k1'").fetchone()) == ("name", "feed")
    assert _version(path) == 1


def test_failed_ddl_rolls_back_and_retry_completes(tmp_path, monkeypatch):
    path = tmp_path / "retry.db"
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA user_version=2")
    original = migrations._evidence_schema

    def fail_after_first_ddl(conn):
        conn.execute("CREATE TABLE injected_partial (id INTEGER)")
        raise RuntimeError("injected DDL failure")

    monkeypatch.setattr(migrations, "_evidence_schema", fail_after_first_ddl)
    with pytest.raises(RuntimeError, match="injected DDL failure"):
        CaseRepository(str(path))
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name='injected_partial'").fetchone()
    monkeypatch.setattr(migrations, "_evidence_schema", original)
    CaseRepository(str(path))
    assert _version(path) == 3
