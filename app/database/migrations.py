"""Atomic, idempotent SQLite migrations shared by case and key repositories.

Version 1 was previously assigned to the resumable OSINT secret redaction.
Versions 2 and 3 add job/analysis metadata and agent evidence storage.
Version 4 adds deterministic findings and append-only analyst dispositions.
Version 9 adds the per-attempt stage outcome record on jobs.
"""

from __future__ import annotations

import secrets
import sqlite3
from collections.abc import Callable

from app.database.ioc_severity import ioc_lookup_alias

LATEST_CASES_VERSION = 9
LATEST_KEYS_VERSION = 1


class UnsupportedSchemaVersion(ValueError):
    """The database was written by a newer application version."""


class MigrationError(ValueError):
    """The database layout cannot be safely upgraded."""


def _version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA user_version").fetchone()[0]


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _columns(conn: sqlite3.Connection, table: str, declarations: dict[str, str]) -> None:
    existing = _table_columns(conn, table)
    for name, declaration in declarations.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")


def _reject_future_profile(conn: sqlite3.Connection, requested: str) -> None:
    """Check the existing file's version before any migration DDL runs."""
    names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    marker = None
    if "schema_profile" in names:
        row = conn.execute("SELECT profile FROM schema_profile WHERE singleton=1").fetchone()
        marker = row[0] if row else None
        if marker is not None and marker not in {"cases", "keys", "combined"}:
            raise MigrationError(f"Invalid schema profile: {marker}")
    if "api_keys" in names and "cases" in names:
        profile = "combined"
    elif marker is not None:
        profile = marker
    elif "api_keys" in names:
        profile = "keys"
    elif "cases" in names:
        profile = "cases"
    else:
        profile = requested
    latest = LATEST_KEYS_VERSION if profile == "keys" else LATEST_CASES_VERSION
    if _version(conn) > latest:
        raise UnsupportedSchemaVersion(f"Unsupported {profile} database version")


def _profile(conn: sqlite3.Connection, component: str) -> str:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_profile (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
        "profile TEXT NOT NULL CHECK(profile IN ('cases','keys','combined')))"
    )
    row = conn.execute("SELECT profile FROM schema_profile WHERE singleton=1").fetchone()
    current = row[0] if row else None
    if current is not None and current not in {"cases", "keys", "combined"}:
        raise MigrationError(f"Invalid schema profile: {current}")
    if current is None:
        names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        known = {
            "schema_profile",
            "sqlite_sequence",
            "osint_redaction_progress",
            "cases",
            "analyses",
            "iocs",
            "ioc_stix_versions",
            "notes",
            "tags",
            "case_tags",
            "jobs",
            "api_keys",
            "api_key_usage",
            "agent_state",
            "agent_keys",
            "agent_usage",
            "agent_capture_inputs",
            "agent_audit",
            "agent_retries",
            "evidence_snapshots",
            "evidence_records",
            "finding_suppressions",
            "supporting_exports",
            "finding_suppression_audit",
        }
        if names - known:
            raise MigrationError(f"Ambiguous database schema: {sorted(names - known)}")
        if "api_keys" in names and "cases" in names:
            current = "combined"
        elif "api_keys" in names:
            current = "keys"
        elif "cases" in names:
            current = "cases"
        else:
            current = component
        conn.execute("INSERT INTO schema_profile VALUES (1,?)", (current,))
    if current != component and current != "combined":
        current = "combined"
        conn.execute("UPDATE schema_profile SET profile='combined' WHERE singleton=1")
    return current


def _core_cases(conn: sqlite3.Connection) -> None:
    statements = (
        "CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT,"
        "status TEXT DEFAULT 'open',severity TEXT DEFAULT 'medium',created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,closed_at TIMESTAMP,source TEXT DEFAULT 'ui')",
        "CREATE TABLE IF NOT EXISTS analyses (id TEXT PRIMARY KEY,case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,"
        "pcap_path TEXT NOT NULL,pcap_hash TEXT,packet_count INTEGER DEFAULT 0,"
        "analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,features_json BLOB,osint_json BLOB,report_md TEXT,"
        "yara_json BLOB,dns_json BLOB,tls_json BLOB,attack_mapping_json BLOB,capture_metrics_json BLOB,"
        "correlations_json BLOB,attack_timeline_json BLOB,session_artifacts_json BLOB,report_updated_at TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS iocs (id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "analysis_id TEXT REFERENCES analyses(id) ON DELETE CASCADE,ioc_type TEXT NOT NULL,value TEXT NOT NULL,"
        "context TEXT,severity TEXT DEFAULT 'medium',UNIQUE(analysis_id,ioc_type,value))",
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,"
        "analysis_id TEXT REFERENCES analyses(id) ON DELETE CASCADE,"
        "content TEXT NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,updated_at TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS tags (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE NOT NULL)",
        "CREATE TABLE IF NOT EXISTS case_tags (case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,"
        "tag_id INTEGER REFERENCES tags(id) ON DELETE CASCADE,PRIMARY KEY(case_id,tag_id))",
        "CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY,case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,"
        "pcap_path TEXT NOT NULL,options_json TEXT,status TEXT NOT NULL DEFAULT 'queued',progress_stage TEXT,"
        "progress_done INTEGER DEFAULT 0,progress_total INTEGER DEFAULT 10,progress_percent INTEGER DEFAULT 0,"
        "progress_message TEXT,submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,started_at TIMESTAMP,"
        "finished_at TIMESTAMP,heartbeat_at TIMESTAMP,error_code TEXT,error_detail TEXT,result_json BLOB,"
        "owner_token TEXT)",
        # Last STIX version the IOC feed published per indicator, so a changed
        # indicator gets a later ``modified`` and an unchanged one repeats it.
        # ``created_ms`` is the ``created`` of the first publication, kept for every later version.
        "CREATE TABLE IF NOT EXISTS ioc_stix_versions (indicator_id TEXT NOT NULL,ioc_type TEXT NOT NULL,"
        "content_sha256 TEXT NOT NULL,modified_ms INTEGER NOT NULL,created_ms INTEGER,"
        "PRIMARY KEY(indicator_id,ioc_type))",
    )
    for statement in statements:
        conn.execute(statement)
    for table, declarations in (
        (
            "cases",
            {
                "description": "TEXT",
                "status": "TEXT DEFAULT 'open'",
                "severity": "TEXT DEFAULT 'medium'",
                "created_at": "TIMESTAMP",
                "updated_at": "TIMESTAMP",
                "closed_at": "TIMESTAMP",
                "source": "TEXT DEFAULT 'ui'",
            },
        ),
        (
            "analyses",
            {
                "pcap_hash": "TEXT",
                "packet_count": "INTEGER DEFAULT 0",
                "analyzed_at": "TIMESTAMP",
                "features_json": "BLOB",
                "osint_json": "BLOB",
                "report_md": "TEXT",
                "yara_json": "BLOB",
                "dns_json": "BLOB",
                "tls_json": "BLOB",
                "attack_mapping_json": "BLOB",
                "capture_metrics_json": "BLOB",
                "correlations_json": "BLOB",
                "attack_timeline_json": "BLOB",
                "session_artifacts_json": "BLOB",
                "report_updated_at": "TIMESTAMP",
            },
        ),
        (
            "jobs",
            {
                "status": "TEXT NOT NULL DEFAULT 'queued'",
                "progress_stage": "TEXT",
                "progress_done": "INTEGER DEFAULT 0",
                "progress_total": "INTEGER DEFAULT 10",
                "progress_percent": "INTEGER DEFAULT 0",
                "progress_message": "TEXT",
                "submitted_at": "TIMESTAMP",
                "started_at": "TIMESTAMP",
                "finished_at": "TIMESTAMP",
                "heartbeat_at": "TIMESTAMP",
                "error_code": "TEXT",
                "error_detail": "TEXT",
                "result_json": "BLOB",
                "owner_token": "TEXT",
            },
        ),
        ("ioc_stix_versions", {"created_ms": "INTEGER"}),
    ):
        _columns(conn, table, declarations)
    for statement in (
        "CREATE INDEX IF NOT EXISTS idx_analyses_case ON analyses(case_id)",
        "CREATE INDEX IF NOT EXISTS idx_iocs_analysis ON iocs(analysis_id)",
        "CREATE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs(ioc_type,value)",
        "CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id)",
        "CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status)",
        "CREATE INDEX IF NOT EXISTS idx_jobs_status_heartbeat ON jobs(status,heartbeat_at)",
        "CREATE INDEX IF NOT EXISTS idx_jobs_case ON jobs(case_id)",
    ):
        conn.execute(statement)


def _supporting_exports(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS supporting_exports (job_id TEXT PRIMARY KEY, "
        "ticket_hash TEXT NOT NULL UNIQUE, principal TEXT NOT NULL, analysis_id TEXT NOT NULL, "
        "stored_hash TEXT NOT NULL, expires REAL NOT NULL, payload BLOB)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_export_expiry ON supporting_exports(expires)")
    conn.execute(
        "CREATE TRIGGER IF NOT EXISTS clear_supporting_export AFTER DELETE ON jobs "
        "WHEN OLD.kind='supporting_export' BEGIN DELETE FROM supporting_exports WHERE job_id=OLD.id; END"
    )


def _cases_current(conn: sqlite3.Connection) -> bool:
    """Read-only fast path for already migrated databases under active writers."""
    if _version(conn) != LATEST_CASES_VERSION:
        return False
    names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master")}
    if (
        not {
            "schema_profile",
            "cases",
            "analyses",
            "jobs",
            "ioc_stix_versions",
            "evidence_snapshots",
            "evidence_records",
            "agent_cancelled_job_no_analysis",
            "clear_supporting_export",
            "agent_capture_inputs",
            "finding_suppressions",
            "supporting_exports",
            "finding_suppression_audit",
            "finding_suppressions_no_update",
            "finding_suppressions_no_delete",
        }
        <= names
    ):
        return False
    return {
        "correlations_json",
        "attack_timeline_json",
        "session_artifacts_json",
        "report_updated_at",
        "findings_json",
        "detector_versions_json",
        "detection_profile_hash",
    } <= _table_columns(conn, "analyses") and (
        {"kind", "owner_token", "stage_outcomes"} <= _table_columns(conn, "jobs")
        and "created_ms" in _table_columns(conn, "ioc_stix_versions")
    )


def prepare_cases_db(conn: sqlite3.Connection) -> int:
    """Install missing legacy core structures before the version-1 redaction."""
    if _cases_current(conn):
        return LATEST_CASES_VERSION
    try:
        conn.execute("BEGIN IMMEDIATE")
        _reject_future_profile(conn, "cases")
        _profile(conn, "cases")
        _core_cases(conn)
        if _version(conn) == LATEST_CASES_VERSION:
            _evidence_schema(conn)
            _capture_accounting(conn)
            _supporting_exports(conn)
            _job_stage_outcomes(conn)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return _version(conn)


def _job_kind(options: str | None) -> str:
    if options is None:
        return "analysis"
    import json

    try:
        parsed = json.loads(options)
    except (TypeError, ValueError):
        return "unknown"
    if not isinstance(parsed, dict):
        return "unknown"
    agent = parsed.get("_agent_id")
    report = parsed.get("_job_type")
    if agent and report:
        return "unknown"
    if agent:
        return "agent_analysis" if isinstance(agent, str) else "unknown"
    if report:
        return "llm_report" if report == "llm_report" else "unknown"
    return "analysis"


def _phase2_cases(conn: sqlite3.Connection) -> None:
    _columns(conn, "analyses", {"correlations_json": "BLOB", "attack_timeline_json": "BLOB"})
    _columns(conn, "jobs", {"kind": "TEXT NOT NULL DEFAULT 'analysis'"})
    for row in conn.execute("SELECT id,options_json FROM jobs"):
        conn.execute("UPDATE jobs SET kind=? WHERE id=?", (_job_kind(row[1]), row[0]))


def _evidence_schema(conn: sqlite3.Connection) -> None:
    statements = (
        "CREATE TABLE IF NOT EXISTS agent_state (name TEXT PRIMARY KEY,value TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS agent_keys (id TEXT PRIMARY KEY,token_hash TEXT UNIQUE NOT NULL,name TEXT NOT NULL,"
        "permissions TEXT NOT NULL,cases TEXT NOT NULL,expires_at TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,"
        "rpm INTEGER NOT NULL,daily_requests INTEGER NOT NULL,"
        "daily_submissions INTEGER NOT NULL,created_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS agent_usage (actor TEXT NOT NULL,bucket TEXT NOT NULL,count INTEGER NOT NULL,"
        "PRIMARY KEY(actor,bucket))",
        "CREATE TABLE IF NOT EXISTS agent_audit (id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT NOT NULL,"
        "action TEXT NOT NULL,case_id TEXT,outcome INTEGER NOT NULL,request_id TEXT NOT NULL,at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS agent_retries (actor TEXT NOT NULL,key TEXT NOT NULL,operation TEXT NOT NULL,"
        "digest TEXT NOT NULL,response TEXT NOT NULL,at TEXT NOT NULL,PRIMARY KEY(actor,key))",
        "CREATE INDEX IF NOT EXISTS idx_agent_audit_actor ON agent_audit(actor,id)",
        "CREATE TRIGGER IF NOT EXISTS agent_audit_no_update BEFORE UPDATE ON agent_audit "
        "BEGIN SELECT RAISE(ABORT,'audit_is_append_only'); END",
        "CREATE TRIGGER IF NOT EXISTS agent_audit_no_delete BEFORE DELETE ON agent_audit "
        "BEGIN SELECT RAISE(ABORT,'audit_is_append_only'); END",
        "CREATE TABLE IF NOT EXISTS evidence_snapshots (analysis_id TEXT NOT NULL,snapshot_id TEXT NOT NULL,"
        "case_id TEXT NOT NULL,manifest TEXT NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(analysis_id,snapshot_id))",
        "CREATE TABLE IF NOT EXISTS evidence_records (analysis_id TEXT NOT NULL,snapshot_id TEXT NOT NULL,"
        "kind TEXT NOT NULL,position INTEGER NOT NULL,id TEXT NOT NULL,type TEXT NOT NULL,value TEXT NOT NULL,"
        "protocol TEXT,source TEXT,destination TEXT,record TEXT NOT NULL,"
        "PRIMARY KEY(analysis_id,snapshot_id,kind,position),UNIQUE(analysis_id,snapshot_id,id))",
        "CREATE INDEX IF NOT EXISTS idx_evidence_filter ON evidence_records(analysis_id,snapshot_id,kind,type,value)",
        "CREATE INDEX IF NOT EXISTS idx_evidence_flow "
        "ON evidence_records(analysis_id,snapshot_id,kind,protocol,source,destination)",
        "CREATE TRIGGER IF NOT EXISTS snapshots_no_update BEFORE UPDATE ON evidence_snapshots "
        "BEGIN SELECT RAISE(ABORT,'snapshot_is_immutable'); END",
        "CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence_records "
        "BEGIN SELECT RAISE(ABORT,'evidence_is_immutable'); END",
        "CREATE TRIGGER IF NOT EXISTS agent_cancelled_job_no_analysis BEFORE INSERT ON analyses "
        "WHEN NEW.id LIKE 'j!_%!_analysis' ESCAPE '!' AND EXISTS(SELECT 1 FROM jobs "
        "WHERE id=substr(NEW.id,1,length(NEW.id)-9) AND status='cancelled') "
        "AND NOT EXISTS(SELECT 1 FROM analyses WHERE id=NEW.id) "
        "BEGIN SELECT RAISE(ABORT,'agent_job_cancelled'); END",
    )
    for statement in statements:
        conn.execute(statement)
    conn.execute("INSERT OR IGNORE INTO agent_state VALUES ('cursor_key',?)", (secrets.token_hex(32),))
    conn.execute("DROP TRIGGER IF EXISTS snapshots_no_delete")
    conn.execute("DROP TRIGGER IF EXISTS evidence_no_delete")
    conn.execute(
        "CREATE TRIGGER IF NOT EXISTS snapshots_no_delete_v2 BEFORE DELETE ON evidence_snapshots "
        "WHEN EXISTS(SELECT 1 FROM cases WHERE id=OLD.case_id) "
        "BEGIN SELECT RAISE(ABORT,'snapshot_is_immutable'); END"
    )
    conn.execute(
        "CREATE TRIGGER IF NOT EXISTS evidence_no_delete_v2 BEFORE DELETE ON evidence_records "
        "WHEN EXISTS(SELECT 1 FROM evidence_snapshots s JOIN cases c ON c.id=s.case_id "
        "WHERE s.analysis_id=OLD.analysis_id AND s.snapshot_id=OLD.snapshot_id) "
        "BEGIN SELECT RAISE(ABORT,'evidence_is_immutable'); END"
    )


def _finding_schema(conn: sqlite3.Connection) -> None:
    """Add versioned findings and auditable, expiring benign dispositions."""
    _columns(
        conn,
        "analyses",
        {"findings_json": "BLOB", "detector_versions_json": "BLOB", "detection_profile_hash": "TEXT"},
    )
    for statement in (
        "CREATE TABLE IF NOT EXISTS finding_suppressions ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL "
        "CHECK(scope IN ('finding','entity','detector_entity')) ,"
        "analysis_id TEXT, finding_id TEXT, detector TEXT, entity_type TEXT, entity_value TEXT,"
        "reason TEXT NOT NULL CHECK(length(trim(reason)) > 0), actor TEXT NOT NULL,"
        "created_at TEXT NOT NULL, expires_at TEXT)",
        "CREATE INDEX IF NOT EXISTS idx_suppression_finding ON finding_suppressions(analysis_id,finding_id)",
        "CREATE INDEX IF NOT EXISTS idx_suppression_entity ON finding_suppressions(entity_type,entity_value,detector)",
        "CREATE TABLE IF NOT EXISTS finding_suppression_audit ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, suppression_id INTEGER NOT NULL, action TEXT NOT NULL,"
        "actor TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL)",
        "CREATE TRIGGER IF NOT EXISTS finding_suppression_audit_no_update BEFORE UPDATE ON finding_suppression_audit "
        "BEGIN SELECT RAISE(ABORT,'audit_is_append_only'); END",
        "CREATE TRIGGER IF NOT EXISTS finding_suppression_audit_no_delete BEFORE DELETE ON finding_suppression_audit "
        "BEGIN SELECT RAISE(ABORT,'audit_is_append_only'); END",
    ):
        conn.execute(statement)


def _immutable_suppression_schema(conn: sqlite3.Connection) -> None:
    """Preserve the rule target with the audit entry and protect both rows."""
    fields = ("scope", "analysis_id", "finding_id", "detector", "entity_type", "entity_value", "expires_at")
    _columns(conn, "finding_suppression_audit", dict.fromkeys(fields, "TEXT"))
    # Older audit rows recorded no target. Keep them intact and append a
    # migration snapshot of each surviving rule, without claiming its original target.
    columns = ",".join(fields)
    conn.execute(
        "INSERT INTO finding_suppression_audit (suppression_id,action,actor,reason,at," + columns + ") "
        "SELECT id,'legacy_rule_snapshot',actor,reason,datetime('now')," + columns + " FROM finding_suppressions"
    )
    for operation in ("UPDATE", "DELETE"):
        conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS finding_suppressions_no_{operation.lower()} "
            f"BEFORE {operation} ON finding_suppressions "
            "BEGIN SELECT RAISE(ABORT,'suppression_is_append_only'); END"
        )
    for table, error in (
        ("finding_suppressions", "suppression_is_append_only"),
        ("finding_suppression_audit", "audit_is_append_only"),
    ):
        conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {table}_no_replace BEFORE INSERT ON {table} "
            f"WHEN EXISTS (SELECT 1 FROM {table} WHERE id=NEW.id) "
            f"BEGIN SELECT RAISE(ABORT,'{error}'); END"
        )


def _capture_accounting(conn: sqlite3.Connection) -> None:
    # Job history can expire before its case. Keep the broker-owned input identity
    # until deletion succeeds, and count admissions independently of retry data.
    if "kind" not in _table_columns(conn, "jobs"):
        _phase2_cases(conn)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS agent_capture_inputs (job_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, "
        "pcap_path TEXT, retired INTEGER NOT NULL DEFAULT 0)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_capture_case ON agent_capture_inputs(case_id)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_deleted_agent_job ON agent_retries(json_extract(response,'$.deleted_job')) "
        "WHERE operation='capture' AND json_valid(response)"
    )
    conn.execute(
        "CREATE TRIGGER IF NOT EXISTS deleted_agent_job_no_analysis BEFORE INSERT ON analyses "
        "WHEN NEW.id LIKE 'j!_%!_analysis' ESCAPE '!' AND "
        "(NOT EXISTS(SELECT 1 FROM cases WHERE id=NEW.case_id) OR EXISTS(SELECT 1 FROM agent_retries "
        "WHERE operation='capture' AND json_valid(response) "
        "AND json_extract(response,'$.deleted_job')=substr(NEW.id,1,length(NEW.id)-9))) "
        "BEGIN SELECT RAISE(ABORT,'agent_job_cancelled'); END"
    )
    conn.execute(
        "INSERT OR IGNORE INTO agent_capture_inputs(job_id,case_id,pcap_path) "
        "SELECT id,case_id,pcap_path FROM jobs WHERE kind='agent_analysis' AND case_id IS NOT NULL"
    )
    conn.execute(
        "INSERT OR IGNORE INTO agent_capture_inputs(job_id,case_id,pcap_path) "
        "SELECT json_extract(r.response,'$.job_id'), c.id, "
        "(SELECT pcap_path FROM analyses WHERE case_id=c.id AND id=json_extract(r.response,'$.job_id') || '_analysis') "
        "FROM agent_retries r JOIN cases c ON c.id=json_extract(r.response,'$.case_id') "
        "WHERE r.operation='capture' AND json_valid(r.response) AND json_type(r.response,'$.job_id')='text'"
    )
    conn.execute(
        "INSERT OR IGNORE INTO agent_usage(actor,bucket,count) "
        "SELECT actor,'captures:' || substr(at,1,10),count(*) FROM agent_retries "
        "WHERE operation='capture' GROUP BY actor,substr(at,1,10)"
    )


def _ioc_lookup_aliases(conn: sqlite3.Connection) -> None:
    """Index alternate IOC spellings while preserving their original values and STIX identities."""
    _columns(conn, "iocs", {"lookup_alias": "TEXT"})
    conn.create_function("ioc_lookup_alias", 2, ioc_lookup_alias, deterministic=True)
    try:
        conn.execute(
            "UPDATE iocs SET lookup_alias=ioc_lookup_alias(ioc_type,value) "
            "WHERE ioc_lookup_alias(ioc_type,value) IS NOT NULL"
        )
    finally:
        conn.create_function("ioc_lookup_alias", 2, None)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_iocs_type_alias ON iocs(ioc_type,lookup_alias) WHERE lookup_alias IS NOT NULL"
    )


def _job_stage_outcomes(conn: sqlite3.Connection) -> None:
    """Add the record of how each stage of a job's current attempt ended.

    A JSON object by stage key, written by the worker as each stage completes and emptied when an
    attempt claims the job. NULL marks a row no attempt of this version has started: one written
    before the column existed, or a job still queued.
    """
    _columns(conn, "jobs", {"stage_outcomes": "TEXT"})


def migrate_cases_db(conn: sqlite3.Connection, *, redact_legacy: Callable[[], None] | None = None) -> int:
    """Upgrade case storage after preserving the legacy redaction migration."""
    if _cases_current(conn):
        return LATEST_CASES_VERSION
    prepare_cases_db(conn)
    if _version(conn) == 0:
        if redact_legacy is None:
            if conn.execute("SELECT 1 FROM analyses WHERE osint_json IS NOT NULL LIMIT 1").fetchone():
                raise MigrationError("OSINT redaction is required before schema migration")
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("PRAGMA user_version=1")
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        else:
            redact_legacy()
    for target, step in (
        (2, _phase2_cases),
        (3, _evidence_schema),
        (4, _finding_schema),
        (5, _immutable_suppression_schema),
        (6, _capture_accounting),
        (7, _ioc_lookup_aliases),
        (8, _supporting_exports),
        (9, _job_stage_outcomes),
    ):
        if _version(conn) >= target:
            continue
        try:
            conn.execute("BEGIN IMMEDIATE")
            if _version(conn) < target:
                step(conn)
                conn.execute(f"PRAGMA user_version={target}")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    return _version(conn)


def _core_keys(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY,key_hash TEXT NOT NULL UNIQUE,"
        "key_prefix TEXT NOT NULL,name TEXT NOT NULL,scope TEXT NOT NULL DEFAULT 'feed',description TEXT DEFAULT '',"
        "created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,expires_at TIMESTAMP,revoked_at TIMESTAMP,"
        "last_used_at TIMESTAMP,total_requests INTEGER DEFAULT 0,rate_limit_rpm INTEGER,source TEXT DEFAULT 'admin')"
    )
    _columns(
        conn,
        "api_keys",
        {
            "scope": "TEXT NOT NULL DEFAULT 'feed'",
            "description": "TEXT DEFAULT ''",
            "created_at": "TIMESTAMP",
            "expires_at": "TIMESTAMP",
            "revoked_at": "TIMESTAMP",
            "last_used_at": "TIMESTAMP",
            "total_requests": "INTEGER DEFAULT 0",
            "rate_limit_rpm": "INTEGER",
            "source": "TEXT DEFAULT 'admin'",
        },
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS api_key_usage (id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,date TEXT NOT NULL,"
        "requests INTEGER NOT NULL DEFAULT 0,UNIQUE(key_id,date))"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_api_key_usage_key_date ON api_key_usage(key_id,date)")


def migrate_keys_db(conn: sqlite3.Connection) -> int:
    """Upgrade a key database, promoting a case file to combined if needed."""
    try:
        conn.execute("BEGIN IMMEDIATE")
        _reject_future_profile(conn, "keys")
        profile = _profile(conn, "keys")
        _core_keys(conn)
        if profile == "keys" and _version(conn) < LATEST_KEYS_VERSION:
            conn.execute(f"PRAGMA user_version={LATEST_KEYS_VERSION}")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return _version(conn)


def migrate_combined_db(conn: sqlite3.Connection, *, redact_legacy: Callable[[], None] | None = None) -> int:
    """Install both schemas under one final write lock and version stamp."""
    if _cases_current(conn):
        marker = conn.execute("SELECT profile FROM schema_profile WHERE singleton=1").fetchone()
        if (
            marker
            and marker[0] == "combined"
            and conn.execute("SELECT 1 FROM sqlite_master WHERE name='api_keys'").fetchone()
        ):
            return LATEST_CASES_VERSION
    prepare_cases_db(conn)
    if _version(conn) == 0:
        if redact_legacy is None:
            if conn.execute("SELECT 1 FROM analyses WHERE osint_json IS NOT NULL LIMIT 1").fetchone():
                raise MigrationError("OSINT redaction is required before schema migration")
        else:
            redact_legacy()
    try:
        conn.execute("BEGIN IMMEDIATE")
        _reject_future_profile(conn, "combined")
        _profile(conn, "cases")
        _profile(conn, "keys")
        _core_keys(conn)
        if _version(conn) < 2:
            _phase2_cases(conn)
        if _version(conn) < 3:
            _evidence_schema(conn)
        if _version(conn) < 4:
            _finding_schema(conn)
        if _version(conn) < 5:
            _immutable_suppression_schema(conn)
        if _version(conn) < 6:
            _capture_accounting(conn)
        if _version(conn) < 7:
            _ioc_lookup_aliases(conn)
        if _version(conn) < 8:
            _supporting_exports(conn)
        if _version(conn) < 9:
            _job_stage_outcomes(conn)
        conn.execute(f"PRAGMA user_version={LATEST_CASES_VERSION}")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return _version(conn)
