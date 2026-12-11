"""Migration regressions for legacy, concurrent, and failed startup."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from app.api.key_repository import KeyRepository
from app.database import migrations
from app.database.migrations import UnsupportedSchemaVersion
from app.database.repository import CaseRepository

HISTORICAL_SCHEMAS = Path(__file__).parent / "fixtures"


HISTORICAL_START = """
import pathlib
import sys
import time
from app.api.key_repository import KeyRepository
from app.database.repository import CaseRepository

path, role, gate = sys.argv[1:]
gate = pathlib.Path(gate)
(gate / f"{role}.ready").write_text("ready", encoding="utf-8")
deadline = time.monotonic() + 20
while not all((gate / f"{name}.ready").exists() for name in ("cases", "keys")):
    if time.monotonic() > deadline:
        raise TimeoutError("second migration process did not reach the barrier")
    time.sleep(0.01)
if role == "cases":
    CaseRepository(path)
else:
    KeyRepository(path)
sys.stdout.write("ok\\n")
"""


def _seed_historical_db(path: Path, tag: str) -> None:
    """Populate every user table from the checked-in tag's DDL snapshot."""
    schema = (HISTORICAL_SCHEMAS / f"historical_schema_{tag}.sql").read_text(encoding="utf-8")
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript(schema)
        conn.execute("INSERT INTO cases (id,title) VALUES ('case-old','Historical case')")
        conn.execute(
            "INSERT INTO analyses (id,case_id,pcap_path,features_json,osint_json) VALUES (?,?,?,?,?)",
            (
                "analysis-old",
                "case-old",
                "old.pcap",
                gzip.compress(b'{"flows":[],"artifacts":{}}', mtime=0),
                gzip.compress(b'{"vt":{"198.51.100.7":{"verdict":"unknown"}}}', mtime=0),
            ),
        )
        conn.execute("INSERT INTO iocs (analysis_id,ioc_type,value) VALUES ('analysis-old','ip','198.51.100.7')")
        conn.execute("INSERT INTO notes (case_id,content) VALUES ('case-old','Keep this note')")
        conn.execute("INSERT INTO tags (name) VALUES ('incident')")
        conn.execute("INSERT INTO case_tags VALUES ('case-old',1)")
        conn.execute(
            "INSERT INTO jobs (id,case_id,pcap_path,options_json,status) VALUES (?,?,?,?,?)",
            ("job-old", "case-old", "old.pcap", '{"_agent_id":"agent-old"}', "done"),
        )
        conn.execute(
            "INSERT INTO api_keys (id,key_hash,key_prefix,name) VALUES ('key-old','hash-old','prefix','Historical key')"
        )
        conn.execute("INSERT INTO api_key_usage (key_id,date,requests) VALUES ('key-old','2026-01-01',7)")
        if tag == "v3.1.0":
            conn.execute("INSERT INTO agent_state VALUES ('cursor_key',?)", ("ab" * 32,))
            conn.execute(
                "INSERT INTO agent_keys VALUES (?,?,?,?,?,?,0,?,?,?,?)",
                (
                    "agent-old",
                    "agent-hash",
                    "Historical agent",
                    '["cases:read"]',
                    '["case-old"]',
                    "2030-01-01T00:00:00+00:00",
                    60,
                    2000,
                    5,
                    "2026-01-01T00:00:00+00:00",
                ),
            )
            conn.execute("INSERT INTO agent_usage VALUES ('agent-old','day:20260101',3)")
            conn.execute(
                "INSERT INTO agent_audit (actor,action,case_id,outcome,request_id,at) "
                "VALUES ('agent-old','read','case-old',1,'request-old','2026-01-01T00:00:00+00:00')"
            )
            conn.execute(
                "INSERT INTO agent_retries VALUES (?,?,?,?,?,?)",
                ("agent-old", "retry-old", "read", "digest-old", '{"ok":true}', "2026-01-01T00:00:00+00:00"),
            )
            manifest = '{"schema_version":"1","analysis_id":"analysis-old","case_id":"case-old"}'
            record = '{"id":"evidence-old","type":"ip","value":"198.51.100.7"}'
            snapshot_id = hashlib.sha256((manifest + record).encode()).hexdigest()
            conn.execute(
                "INSERT INTO evidence_snapshots VALUES (?,?,?,?,?)",
                ("analysis-old", snapshot_id, "case-old", manifest, "2026-01-01T00:00:00+00:00"),
            )
            conn.execute(
                "INSERT INTO evidence_records VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "analysis-old",
                    snapshot_id,
                    "evidence",
                    0,
                    "evidence-old",
                    "ip",
                    "198.51.100.7",
                    "",
                    "",
                    "",
                    record,
                ),
            )


def _historical_rows(
    path: Path, columns: dict[str, tuple[str, ...]] | None = None
) -> tuple[dict[str, tuple[int, str]], dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    with closing(sqlite3.connect(path)) as conn, conn:
        tables = [
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        ]
        if columns is None:
            columns = {table: tuple(row[1] for row in conn.execute(f"PRAGMA table_info({table})")) for table in tables}
        fingerprints = {}
        for table, names in columns.items():
            selected = ",".join(f'"{name}"' for name in names)
            rows = [tuple(row) for row in conn.execute(f"SELECT {selected} FROM {table} ORDER BY rowid")]
            fingerprints[table] = (len(rows), hashlib.sha256(repr(rows).encode()).hexdigest())
        ids = {
            table: tuple(row[0] for row in conn.execute(f"SELECT {column} FROM {table} ORDER BY rowid"))
            for table, column in (
                ("cases", "id"),
                ("analyses", "id"),
                ("jobs", "id"),
                ("api_keys", "id"),
                ("agent_keys", "id"),
                ("evidence_snapshots", "snapshot_id"),
                ("evidence_records", "id"),
            )
            if table in tables
        }
        return fingerprints, ids, columns


def _version(path):
    with closing(sqlite3.connect(path)) as conn, conn:
        return conn.execute("PRAGMA user_version").fetchone()[0]


def test_new_and_partial_legacy_case_schema_are_upgraded(tmp_path):
    fresh = tmp_path / "fresh.db"
    CaseRepository(str(fresh))
    assert _version(fresh) == 9
    assert _version(fresh) == _version(tmp_path / "fresh.db")

    legacy = tmp_path / "legacy.db"
    with closing(sqlite3.connect(legacy)) as conn, conn:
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
    with closing(migrated._get_conn()) as conn, conn:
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
    assert _version(legacy) == 9


def test_simultaneous_migrators_serialize_and_future_version_rejects(tmp_path):
    path = tmp_path / "cases.db"
    with ThreadPoolExecutor(max_workers=2) as pool:
        ids = list(pool.map(lambda _: CaseRepository(str(path))._db_path, range(2)))
    assert ids == [path, path]
    assert _version(path) == 9
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("PRAGMA user_version=999")
    with pytest.raises(UnsupportedSchemaVersion):
        CaseRepository(str(path))
    assert _version(path) == 999


def test_combined_path_promotes_existing_case_database(tmp_path):
    path = tmp_path / "combined.db"
    CaseRepository(str(path))
    KeyRepository(str(path))
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == "combined"
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='api_keys'").fetchone()


def test_simultaneous_case_and_key_startup_promotes_to_combined(tmp_path):
    path = tmp_path / "shared.db"
    with ThreadPoolExecutor(max_workers=2) as pool:
        cases = pool.submit(CaseRepository, str(path))
        keys = pool.submit(KeyRepository, str(path))
        assert cases.result()._db_path == keys.result()._db_path == path
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == "combined"
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='agent_cancelled_job_no_analysis'").fetchone()
    assert _version(path) == 9


def test_api_shared_path_initializes_combined_schema_before_key_repo(tmp_path, monkeypatch):
    path = tmp_path / "api.db"
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(path))
    CaseRepository(str(path))
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == "combined"
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='api_keys'").fetchone()


def test_partial_legacy_key_schema_is_added_without_losing_key(tmp_path):
    path = tmp_path / "keys.db"
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("CREATE TABLE api_keys (id TEXT PRIMARY KEY, key_hash TEXT UNIQUE, key_prefix TEXT, name TEXT)")
        conn.execute("INSERT INTO api_keys VALUES ('k1','hash','prefix','name')")
    repo = KeyRepository(str(path))
    with closing(repo._get_conn()) as conn, conn:
        assert tuple(conn.execute("SELECT name,scope FROM api_keys WHERE id='k1'").fetchone()) == ("name", "feed")
    assert _version(path) == 1


@pytest.mark.parametrize("future_version", [2, 3])
def test_key_only_future_version_rejects_before_any_ddl(tmp_path, future_version):
    path = tmp_path / "future-keys.db"
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("CREATE TABLE api_keys (id TEXT PRIMARY KEY, key_hash TEXT UNIQUE, key_prefix TEXT, name TEXT)")
        conn.execute("INSERT INTO api_keys VALUES ('k1','hash','prefix','name')")
        conn.execute(f"PRAGMA user_version={future_version}")
        before = conn.execute("SELECT type,name,sql FROM sqlite_master ORDER BY type,name").fetchall()

    for repository in (KeyRepository, CaseRepository):
        with pytest.raises(UnsupportedSchemaVersion):
            repository(str(path))
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("SELECT type,name,sql FROM sqlite_master ORDER BY type,name").fetchall() == before
        assert conn.execute("SELECT id,key_hash FROM api_keys").fetchall() == [("k1", "hash")]
        assert conn.execute("PRAGMA user_version").fetchone()[0] == future_version


def test_failed_ddl_rolls_back_and_retry_completes(tmp_path, monkeypatch):
    path = tmp_path / "retry.db"
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("PRAGMA user_version=2")
    original = migrations._evidence_schema

    def fail_after_first_ddl(conn):
        conn.execute("CREATE TABLE injected_partial (id INTEGER)")
        raise RuntimeError("injected DDL failure")

    monkeypatch.setattr(migrations, "_evidence_schema", fail_after_first_ddl)
    with pytest.raises(RuntimeError, match="injected DDL failure"):
        CaseRepository(str(path))
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name='injected_partial'").fetchone()
    monkeypatch.setattr(migrations, "_evidence_schema", original)
    CaseRepository(str(path))
    assert _version(path) == 9


@pytest.mark.parametrize("tag", ["v2.0.0", "v3.1.0"])
def test_populated_historical_db_survives_two_process_start_and_repeat_open(tmp_path, monkeypatch, tag):
    path = tmp_path / f"{tag}.db"
    _seed_historical_db(path, tag)
    before, before_ids, original_columns = _historical_rows(path)
    assert all(count == 1 for count, _ in before.values()), before
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(path))

    gate = tmp_path / "barrier"
    gate.mkdir()
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(root) + os.pathsep + env.get("PYTHONPATH", "")
    workers = [
        subprocess.Popen(
            [sys.executable, "-c", HISTORICAL_START, str(path), role, str(gate)],
            cwd=root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for role in ("cases", "keys")
    ]
    try:
        outcomes = [worker.communicate(timeout=60) for worker in workers]
        assert [worker.returncode for worker in workers] == [0, 0], outcomes
        assert len({worker.pid for worker in workers}) == 2
        assert all((gate / f"{role}.ready").exists() for role in ("cases", "keys"))
        assert [stdout for stdout, _ in outcomes] == ["ok\n", "ok\n"]
    finally:
        for worker in workers:
            if worker.poll() is None:
                worker.kill()
                worker.wait(timeout=5)

    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 9
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == "combined"
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='agent_cancelled_job_no_analysis'").fetchone()
    migrated, migrated_ids, _ = _historical_rows(path, original_columns)
    assert migrated == before
    assert {table: migrated_ids[table] for table in before_ids} == before_ids

    CaseRepository(str(path))
    KeyRepository(str(path))
    reopened, reopened_ids, _ = _historical_rows(path, original_columns)
    assert reopened == before
    assert {table: reopened_ids[table] for table in before_ids} == before_ids


@pytest.mark.parametrize("malformed", [False, True])
def test_v5_capture_ownership_and_quota_survive_job_expiry_and_reopen(tmp_path, malformed):
    path = tmp_path / "agent.db"
    repo = CaseRepository(str(path))
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("DROP TRIGGER deleted_agent_job_no_analysis")
        conn.execute("DROP INDEX idx_deleted_agent_job")
        conn.execute("DROP TABLE agent_capture_inputs")
        conn.execute("PRAGMA user_version=5")
        conn.execute("INSERT INTO cases(id,title) VALUES ('old','Saved')")
        job = "j_0123456789abcdef"
        owned = str(tmp_path / ("agent_" + "1" * 32 + ".pcap"))
        conn.execute("INSERT INTO analyses(id,case_id,pcap_path) VALUES ('unrelated','old','external.pcap')")
        conn.execute("INSERT INTO analyses(id,case_id,pcap_path) VALUES (?,'old',?)", (job + "_analysis", owned))
        conn.execute(
            "INSERT INTO agent_retries VALUES (?,?,?,?,?,?)",
            (
                "actor",
                "previous-key",
                "capture",
                "digest",
                json.dumps({"job_id": job, "case_id": "old", "schema_version": 1}),
                "2026-12-10T01:00:00+00:00",
            ),
        )
        if malformed:
            conn.execute(
                "INSERT INTO agent_retries VALUES ('actor','broken','capture','digest','{','2026-12-10T02:00:00+00:00')"
            )
    for _ in range(2):
        with closing(CaseRepository(str(path))._get_conn()) as conn, conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 9
            assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert tuple(conn.execute("SELECT job_id,pcap_path FROM agent_capture_inputs").fetchone()) == (job, owned)
            assert conn.execute(
                "SELECT count FROM agent_usage WHERE actor='actor' AND bucket='captures:2026-12-10'"
            ).fetchone()[0] == (2 if malformed else 1)
    assert repo.delete_case("old")
    with closing(repo._get_conn()) as conn, conn:
        assert conn.execute("SELECT count(*) FROM agent_retries WHERE key='broken'").fetchone()[0] == int(malformed)


def test_v6_ioc_spelling_upgrade_preserves_rows_and_indexes_aliases(tmp_path):
    path = tmp_path / "variants.db"
    CaseRepository(str(path))
    with closing(sqlite3.connect(path)) as conn, conn:
        # Replace only this table with its v6 definition.
        conn.execute("DROP TABLE iocs")
        conn.execute(
            "CREATE TABLE iocs (id INTEGER PRIMARY KEY, analysis_id TEXT, ioc_type TEXT, value TEXT, "
            "severity TEXT, context TEXT)"
        )
        conn.executemany(
            "INSERT INTO iocs VALUES (?,?,?,?,?,?)",
            [
                (7, "a", "domain", "Mixed.Test.", "high", "DNS"),
                (8, "a", "ip", "10.0.0.5", "low", "PCAP"),
                (9, "a", "url", "HTTP://Example.test/A", "medium", "HTTP"),
            ],
        )
        conn.execute("PRAGMA user_version=6")
    CaseRepository(str(path))
    with closing(sqlite3.connect(path)) as conn, conn:
        rows = conn.execute("SELECT id,value,severity,lookup_alias FROM iocs ORDER BY id").fetchall()
        assert rows == [
            (7, "Mixed.Test.", "high", "mixed.test"),
            (8, "10.0.0.5", "low", None),
            (9, "HTTP://Example.test/A", "medium", None),
        ]
        for column, index in [("value", "idx_iocs_type_value"), ("lookup_alias", "idx_iocs_type_alias")]:
            plan = conn.execute(
                f"EXPLAIN QUERY PLAN SELECT analysis_id FROM iocs WHERE ioc_type=? AND {column}=?",
                ("domain", "mixed.test"),
            ).fetchall()
            assert any(index in row[3] for row in plan)


def _released_v8_migrations():
    """The migration module of the released version-8 schema (see the fixture's header)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("migrations_v8", HISTORICAL_SCHEMAS / "migrations_v8.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.LATEST_CASES_VERSION == 8
    return module


@pytest.mark.parametrize("profile", ["cases", "combined"])
@pytest.mark.parametrize("parent", ["db8ae8c", "b2807d2"])
def test_version_8_database_gains_the_stage_outcome_record_and_serves_jobs(tmp_path, monkeypatch, profile, parent):
    """The round-4 review's Critical: a database the parent revision created must start and read jobs."""
    from fastapi.testclient import TestClient

    from app.api.deps import get_repo
    from app.contracts.ui import UiBootstrapResponse, UiJobsResponse
    from app.database.connection import connect_sqlite
    from app.database.models import Job, JobStatus
    from app.services import jobs as jobs_service
    from app.utils.config_manager import ConfigManager
    from app.web import app as web_app
    from app.web import state as web_state

    released = _released_v8_migrations()
    path = tmp_path / f"{profile}-{parent}.db"
    conn = connect_sqlite(path)
    try:
        (released.migrate_combined_db if profile == "combined" else released.migrate_cases_db)(conn)
        if parent == "b2807d2":
            # That revision's only schema change: a jobs column its core migration added to new files.
            conn.execute("ALTER TABLE jobs ADD COLUMN attempt_started_at TEXT")
        conn.execute("INSERT INTO cases (id,title) VALUES ('case-old','old.pcap')")
        conn.execute(
            "INSERT INTO jobs (id,case_id,pcap_path,options_json,status,kind,progress_stage,progress_done,"
            "progress_total,progress_percent,progress_message,submitted_at,started_at,finished_at,heartbeat_at,"
            "error_code,error_detail) VALUES ('job-old-failed','case-old','/data/old.pcap',?,'failed','analysis',"
            "'LLM report',8,10,5,'Generating the saved threat narrative','2026-12-09T09:00:00','2026-12-09T09:00:01',"
            "'2026-12-09T09:05:00','2026-12-09T09:05:00','pipeline_error','The AI report stage stopped')",
            (json.dumps({"egress_policy": "offline", "osint_enabled": False, "do_yara": True, "llm_enabled": True}),),
        )
        conn.commit()
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 8
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == profile
        assert "stage_outcomes" not in {row[1] for row in conn.execute("PRAGMA table_info(jobs)")}
    finally:
        conn.close()

    if profile == "combined":
        monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(path))
    else:
        monkeypatch.delenv("PCAP_HUNTER_API_DB_PATH", raising=False)
    repo = CaseRepository(str(path))
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 9
        assert conn.execute("SELECT profile FROM schema_profile").fetchone()[0] == profile
        assert "stage_outcomes" in {row[1] for row in conn.execute("PRAGMA table_info(jobs)")}
        # The old job keeps no record: nothing is invented for an attempt that never wrote one.
        assert conn.execute("SELECT status,stage_outcomes FROM jobs WHERE id='job-old-failed'").fetchone() == (
            "failed",
            None,
        )

    # Claiming a new job, which raised "no such column" and left it queued.
    repo.create_job(Job(id="job-new", case_id="case-old", pcap_path="/data/old.pcap", options_json="{}"))
    lease = jobs_service.claim_job(repo, "job-new", expected_owner=None)
    assert lease is not None
    assert repo.get_job("job-new").status == JobStatus.RUNNING
    CaseRepository(str(path), job_lease=lease).complete_job_stage(
        "job-new", "YARA Scanning", "Skipped — no carved files", outcomes={"yara_scan": "nothing_to_scan"}
    )

    manager = ConfigManager(tmp_path / "settings.json")
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "get_config_manager", lambda: manager)
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)
    app = web_app.create_app()
    app.dependency_overrides[get_repo] = lambda: repo
    client = TestClient(app, base_url="http://localhost")
    for url, model in (("/api/ui/jobs", UiJobsResponse), ("/api/ui/bootstrap", UiBootstrapResponse)):
        with web_state._JOB_STAGE_CACHE_LOCK:
            web_state._JOB_STAGE_CACHE.clear()
        response = client.get(url)
        assert response.status_code == 200, (url, response.text)
        jobs = {job.id: job for job in model.model_validate(response.json()).jobs}
        assert jobs["job-new"].status == "running"
        assert jobs["job-new"].stages == ["yara_scan_skipped"]
        assert jobs["job-new"].skip_reasons["yara_scan"] == "nothing_to_scan"
        assert (jobs["job-old-failed"].status, jobs["job-old-failed"].stages) == ("failed", None)

    # A second start finds the schema current and changes nothing.
    CaseRepository(str(path))
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 9
        assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 2
