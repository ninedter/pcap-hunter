"""Repository layer for Case Management database operations."""

from __future__ import annotations

import gzip
import json
import math
import sqlite3
import threading
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np

from app.database.models import (
    IOC,
    Analysis,
    AnalysisSummary,
    Case,
    CaseStatus,
    IOCType,
    Job,
    JobStatus,
    Note,
    Severity,
)
from app.pipeline.osint import redact_secrets
from app.utils.logger import get_logger

logger = get_logger(__name__)

JSON_COMPRESSION_LEVEL = 6
_OSINT_REDACTION_VERSION = 1
_OSINT_REDACTION_BATCH_SIZE = 200


def _redact_stored_osint(value: Any) -> Any:
    """Apply the pipeline's secret filter to text anywhere in a stored OSINT value."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {key: _redact_stored_osint(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_stored_osint(item) for item in value]
    return value


# Flow counts live inside the compressed features blob. Listings need only the
# count, so it is computed once per stored blob and remembered; the key changes
# whenever the analysis is re-saved with different features.
_FLOW_COUNT_CACHE_MAX = 4096
_flow_count_cache: OrderedDict[tuple[str, str, str, int], int] = OrderedDict()
_flow_count_lock = threading.Lock()


class CaseRepository:
    """Repository for case management CRUD operations."""

    def __init__(self, db_path: str | None = None):
        """
        Initialize repository with database path.

        Args:
            db_path: Path to SQLite database. Defaults to data/cases.db
        """
        if db_path:
            self._db_path = Path(db_path)
        else:
            self._db_path = Path(__file__).parent.parent.parent / "data" / "cases.db"

        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _get_conn(self) -> sqlite3.Connection:
        """Get database connection."""
        conn = sqlite3.connect(str(self._db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _init_schema(self):
        """Initialize database schema."""
        conn = self._get_conn()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                -- Cases table
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT,
                    status TEXT DEFAULT 'open',
                    severity TEXT DEFAULT 'medium',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    closed_at TIMESTAMP,
                    source TEXT DEFAULT 'ui'
                );

                -- Analyses linked to cases
                CREATE TABLE IF NOT EXISTS analyses (
                    id TEXT PRIMARY KEY,
                    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
                    pcap_path TEXT NOT NULL,
                    pcap_hash TEXT,
                    packet_count INTEGER DEFAULT 0,
                    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    features_json TEXT,
                    osint_json TEXT,
                    report_md TEXT,
                    yara_json TEXT,
                    dns_json TEXT,
                    tls_json TEXT,
                    attack_mapping_json TEXT,
                    capture_metrics_json TEXT,
                    correlations_json BLOB,
                    attack_timeline_json BLOB,
                    session_artifacts_json TEXT,
                    report_updated_at TIMESTAMP
                );

                -- IOCs extracted from analyses
                CREATE TABLE IF NOT EXISTS iocs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_id TEXT REFERENCES analyses(id) ON DELETE CASCADE,
                    ioc_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    context TEXT,
                    severity TEXT DEFAULT 'medium',
                    UNIQUE(analysis_id, ioc_type, value)
                );

                -- User notes
                CREATE TABLE IF NOT EXISTS notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
                    analysis_id TEXT REFERENCES analyses(id) ON DELETE CASCADE,
                    content TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP
                );

                -- Tags for organization
                CREATE TABLE IF NOT EXISTS tags (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL
                );

                CREATE TABLE IF NOT EXISTS case_tags (
                    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
                    tag_id INTEGER REFERENCES tags(id) ON DELETE CASCADE,
                    PRIMARY KEY (case_id, tag_id)
                );

                -- Jobs table for async pipeline execution
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
                    pcap_path TEXT NOT NULL,
                    options_json TEXT,
                    status TEXT NOT NULL DEFAULT 'queued',
                    progress_stage TEXT,
                    progress_done INTEGER DEFAULT 0,
                    progress_total INTEGER DEFAULT 10,
                    progress_percent INTEGER DEFAULT 0,
                    progress_message TEXT,
                    submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    started_at TIMESTAMP,
                    finished_at TIMESTAMP,
                    heartbeat_at TIMESTAMP,
                    error_code TEXT,
                    error_detail TEXT,
                    result_json BLOB,
                    owner_token TEXT
                );

                -- Indexes
                CREATE INDEX IF NOT EXISTS idx_analyses_case ON analyses(case_id);
                CREATE INDEX IF NOT EXISTS idx_iocs_analysis ON iocs(analysis_id);
                CREATE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs(ioc_type, value);
                CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id);
                CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
                CREATE INDEX IF NOT EXISTS idx_jobs_status_heartbeat ON jobs(status, heartbeat_at);
                CREATE INDEX IF NOT EXISTS idx_jobs_case ON jobs(case_id);
                """
            )
            for table, column, declaration in (
                ("analyses", "attack_mapping_json", "TEXT"),
                ("analyses", "capture_metrics_json", "TEXT"),
                ("analyses", "session_artifacts_json", "TEXT"),
                ("analyses", "correlations_json", "BLOB"),
                ("analyses", "attack_timeline_json", "BLOB"),
                ("analyses", "report_updated_at", "TIMESTAMP"),
                ("cases", "source", "TEXT DEFAULT 'ui'"),
                ("jobs", "progress_percent", "INTEGER DEFAULT 0"),
                ("jobs", "progress_message", "TEXT"),
                ("jobs", "owner_token", "TEXT"),
            ):
                self._ensure_column(conn, table, column, declaration)
            conn.commit()
            self._migrate_stored_osint(conn)
        finally:
            conn.close()

    def _migrate_stored_osint(self, conn: sqlite3.Connection) -> None:
        """Redact legacy OSINT blobs in resumable batches across API/UI starts.

        PRAGMA user_version=1 is reserved for this migration. The progress
        table remains after completion so concurrent starts can read it safely;
        later schema migrations can use subsequent user_version values.
        """
        if conn.execute("PRAGMA user_version").fetchone()[0] >= _OSINT_REDACTION_VERSION:
            return
        try:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("PRAGMA user_version").fetchone()[0] >= _OSINT_REDACTION_VERSION:
                conn.commit()
                return
            conn.execute(
                "CREATE TABLE IF NOT EXISTS osint_redaction_progress "
                "(singleton INTEGER PRIMARY KEY CHECK (singleton=1), last_rowid INTEGER NOT NULL)"
            )
            conn.execute("INSERT OR IGNORE INTO osint_redaction_progress VALUES (1, 0)")
            conn.commit()
        except Exception:
            conn.rollback()
            raise

        changed = 0
        while True:
            if conn.execute("PRAGMA user_version").fetchone()[0] >= _OSINT_REDACTION_VERSION:
                return
            last_rowid = conn.execute("SELECT last_rowid FROM osint_redaction_progress WHERE singleton=1").fetchone()[0]
            rows = conn.execute(
                "SELECT rowid AS migration_rowid, id, osint_json FROM analyses "
                "WHERE rowid > ? AND osint_json IS NOT NULL ORDER BY rowid LIMIT ?",
                (last_rowid, _OSINT_REDACTION_BATCH_SIZE),
            ).fetchall()
            # Parse and compress outside the write transaction. Read paths still
            # redact until every batch has completed and version 1 is set.
            processed = []
            for row in rows:
                osint = self._decompress_json(row["osint_json"])
                if osint is None:
                    raise ValueError(f"Stored OSINT data is unreadable for analysis {row['id']}")
                redacted = _redact_stored_osint(osint)
                redacted_blob = self._compress_json(redacted) if redacted != osint else None
                processed.append((row["migration_rowid"], row["osint_json"], redacted_blob))

            try:
                conn.execute("BEGIN IMMEDIATE")
                if conn.execute("PRAGMA user_version").fetchone()[0] >= _OSINT_REDACTION_VERSION:
                    conn.commit()
                    return
                current_rowid = conn.execute(
                    "SELECT last_rowid FROM osint_redaction_progress WHERE singleton=1"
                ).fetchone()[0]
                if current_rowid != last_rowid:
                    conn.rollback()
                    continue  # Another startup completed this batch first.
                retry = False
                changed_in_batch = 0
                for rowid, original_blob, redacted_blob in processed:
                    if redacted_blob is None:
                        current = conn.execute("SELECT osint_json FROM analyses WHERE rowid=?", (rowid,)).fetchone()
                        if current is not None and current[0] != original_blob:
                            retry = True
                            break
                    else:
                        result = conn.execute(
                            "UPDATE analyses SET osint_json=? WHERE rowid=? AND osint_json=?",
                            (redacted_blob, rowid, original_blob),
                        )
                        if result.rowcount:
                            changed_in_batch += 1
                        elif conn.execute("SELECT 1 FROM analyses WHERE rowid=?", (rowid,)).fetchone():
                            retry = True
                            break
                if retry:
                    conn.rollback()
                    continue
                next_rowid = rows[-1]["migration_rowid"] if rows else last_rowid
                if rows:
                    conn.execute("UPDATE osint_redaction_progress SET last_rowid=? WHERE singleton=1", (next_rowid,))
                finished = (
                    len(rows) < _OSINT_REDACTION_BATCH_SIZE
                    and not conn.execute(
                        "SELECT 1 FROM analyses WHERE rowid > ? AND osint_json IS NOT NULL LIMIT 1", (next_rowid,)
                    ).fetchone()
                )
                if finished:
                    conn.execute(f"PRAGMA user_version={_OSINT_REDACTION_VERSION}")
                conn.commit()
                changed += changed_in_batch
                if finished:
                    if changed:
                        logger.info("Redacted stored OSINT secrets in %d analyses", changed)
                    return
            except Exception:
                conn.rollback()
                raise

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, declaration: str) -> None:
        """Add a column when it is missing (additive, idempotent migration).

        The UI and API processes share one database file and may boot at the
        same moment, so losing the ``ADD COLUMN`` race to the other process is
        expected and ignored.

        Args:
            conn: Open connection.
            table: Table name (trusted constant).
            column: Column name (trusted constant).
            declaration: Column type/default clause (trusted constant).
        """
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column in existing:
            return
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc).lower():
                raise

    # ==================== Case CRUD ====================

    def create_case(self, case: Case) -> str:
        """
        Create a new case.

        Args:
            case: Case object to create.

        Returns:
            Generated case ID.
        """
        if not case.id:
            case.id = str(uuid.uuid4())[:8]

        conn = self._get_conn()
        try:
            conn.execute(
                """
                INSERT INTO cases (id, title, description, status, severity, created_at, updated_at, closed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case.id,
                    case.title,
                    case.description,
                    case.status.value,
                    case.severity.value,
                    case.created_at.isoformat(),
                    case.updated_at.isoformat(),
                    case.closed_at.isoformat() if case.closed_at else None,
                ),
            )

            # Add tags
            for tag in case.tags:
                self._add_tag_internal(conn, case.id, tag)

            conn.commit()
            logger.info("Created case: %s", case.id)
            return case.id
        finally:
            conn.close()

    def get_case(self, case_id: str) -> Case | None:
        """
        Get case by ID with all relations.

        Args:
            case_id: Case ID.

        Returns:
            Case object or None if not found.
        """
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            if not row:
                return None

            case = self._row_to_case(dict(row))

            # Load tags
            case.tags = self._get_case_tags(conn, case_id)

            # Load analyses
            case.analyses = self._get_case_analyses(conn, case_id)

            # Load notes
            case.notes = self._get_case_notes(conn, case_id)

            return case
        finally:
            conn.close()

    def list_cases(
        self,
        status: CaseStatus | None = None,
        tags: list[str] | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Case]:
        """
        List cases with optional filters.

        Args:
            status: Filter by status.
            tags: Filter by tags.
            search: Search in title and description.
            limit: Maximum results.
            offset: Results offset.

        Returns:
            List of Case objects.
        """
        conn = self._get_conn()
        try:
            query = (
                "SELECT DISTINCT c.*, "
                "(SELECT COUNT(*) FROM analyses a WHERE a.case_id = c.id) AS analysis_count FROM cases c"
            )
            params: list[Any] = []
            conditions = []

            if tags:
                query += " JOIN case_tags ct ON c.id = ct.case_id JOIN tags t ON ct.tag_id = t.id"
                placeholders = ",".join("?" * len(tags))
                conditions.append(f"t.name IN ({placeholders})")
                params.extend(tags)

            if status:
                conditions.append("c.status = ?")
                params.append(status.value)

            if search:
                escaped_search = self._escape_like(search)
                conditions.append("(c.title LIKE ? ESCAPE '\\' OR c.description LIKE ? ESCAPE '\\')")
                params.extend([f"%{escaped_search}%", f"%{escaped_search}%"])

            if conditions:
                query += " WHERE " + " AND ".join(conditions)

            query += " ORDER BY c.updated_at DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])

            rows = conn.execute(query, params).fetchall()
            cases: list[Case] = []
            for row in rows:
                case = self._row_to_case(dict(row))
                case._analysis_count = int(row["analysis_count"] or 0)
                cases.append(case)

            if cases:
                case_ids = [case.id for case in cases]
                placeholders = ",".join("?" for _ in case_ids)
                tag_rows = conn.execute(
                    f"""
                    SELECT ct.case_id, t.name
                    FROM case_tags ct
                    JOIN tags t ON t.id = ct.tag_id
                    WHERE ct.case_id IN ({placeholders})
                    ORDER BY t.name
                    """,
                    case_ids,
                ).fetchall()
                tags_by_case: dict[str, list[str]] = {case_id: [] for case_id in case_ids}
                for tag_row in tag_rows:
                    tags_by_case[tag_row["case_id"]].append(tag_row["name"])
                for case in cases:
                    case.tags = tags_by_case[case.id]

            return cases
        finally:
            conn.close()

    def list_case_summaries(self, limit: int = 100) -> list[tuple[Case, list[AnalysisSummary]]]:
        """List recent cases with tags, notes and per-analysis summary fields.

        Unlike calling ``get_case`` per case, this never decompresses the
        OSINT, YARA, DNS, TLS, ATT&CK, capture-metric or session-artifact
        blobs, and reads a features blob only the first time its flow count is
        needed (see ``_flow_count``).

        Args:
            limit: Maximum number of cases, most recently updated first.

        Returns:
            ``(case, analysis_summaries)`` pairs. ``case.analyses`` is left
            empty; ``case.tags`` and ``case.notes`` match ``get_case``.
        """
        return self._summarize_cases(self.list_cases(limit=limit))

    def get_case_summary(self, case_id: str) -> tuple[Case, list[AnalysisSummary]] | None:
        """Summary of a single case (see ``list_case_summaries``), or None if missing."""
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        return self._summarize_cases([self._row_to_case(dict(row))])[0]

    def _summarize_cases(self, cases: list[Case]) -> list[tuple[Case, list[AnalysisSummary]]]:
        if not cases:
            return []
        case_ids = [case.id for case in cases]
        placeholders = ",".join("?" for _ in case_ids)
        by_case: dict[str, list[AnalysisSummary]] = {case_id: [] for case_id in case_ids}
        conn = self._get_conn()
        try:
            rows = conn.execute(
                f"""
                SELECT a.id, a.case_id, a.pcap_path, a.packet_count, a.analyzed_at,
                       length(a.features_json) AS features_len,
                       (SELECT COUNT(*) FROM iocs i WHERE i.analysis_id = a.id) AS ioc_count
                FROM analyses a
                WHERE a.case_id IN ({placeholders})
                ORDER BY a.rowid
                """,  # noqa: S608 - placeholders only
                case_ids,
            ).fetchall()
            for row in rows:
                analyzed_at = row["analyzed_at"]
                if isinstance(analyzed_at, str):
                    analyzed_at = datetime.fromisoformat(analyzed_at)
                by_case[row["case_id"]].append(
                    AnalysisSummary(
                        id=row["id"],
                        case_id=row["case_id"] or "",
                        pcap_path=row["pcap_path"] or "",
                        packet_count=row["packet_count"] or 0,
                        analyzed_at=analyzed_at or datetime.now(timezone.utc),
                        flow_count=self._flow_count(conn, row),
                        ioc_count=int(row["ioc_count"] or 0),
                    )
                )
            for case in cases:
                # Same helpers as get_case, so tag and note order are identical.
                case.tags = self._get_case_tags(conn, case.id)
                case.notes = self._get_case_notes(conn, case.id)
                case.analyses = []
                case._analysis_count = len(by_case[case.id])
        finally:
            conn.close()
        return [(case, by_case[case.id]) for case in cases]

    def _flow_count(self, conn: sqlite3.Connection, row: sqlite3.Row) -> int:
        """Number of flows in an analysis, decompressing its features blob at most once."""
        features_len = row["features_len"]
        if not features_len:
            return 0
        key = (str(self._db_path), row["id"], str(row["analyzed_at"]), int(features_len))
        with _flow_count_lock:
            cached = _flow_count_cache.get(key)
            if cached is not None:
                _flow_count_cache.move_to_end(key)
                return cached
        blob = conn.execute("SELECT features_json FROM analyses WHERE id = ?", (row["id"],)).fetchone()
        features = self._decompress_json(blob["features_json"]) if blob else None
        flows = features.get("flows") if isinstance(features, dict) else None
        try:
            count = len(flows or [])
        except TypeError:
            count = 0
        with _flow_count_lock:
            _flow_count_cache[key] = count
            while len(_flow_count_cache) > _FLOW_COUNT_CACHE_MAX:
                _flow_count_cache.popitem(last=False)
        return count

    def update_case(self, case: Case) -> None:
        """
        Update case metadata.

        Args:
            case: Case object with updated fields.
        """
        case.updated_at = datetime.now()
        conn = self._get_conn()
        try:
            conn.execute(
                """
                UPDATE cases SET
                    title = ?, description = ?, status = ?, severity = ?,
                    updated_at = ?, closed_at = ?
                WHERE id = ?
                """,
                (
                    case.title,
                    case.description,
                    case.status.value,
                    case.severity.value,
                    case.updated_at.isoformat(),
                    case.closed_at.isoformat() if case.closed_at else None,
                    case.id,
                ),
            )

            # Update tags
            conn.execute("DELETE FROM case_tags WHERE case_id = ?", (case.id,))
            for tag in case.tags:
                self._add_tag_internal(conn, case.id, tag)

            conn.commit()
            logger.info("Updated case: %s", case.id)
        finally:
            conn.close()

    def delete_case(self, case_id: str) -> bool:
        """
        Delete case and all related data.

        The schema declares ON DELETE CASCADE foreign keys, but SQLite's
        foreign_keys pragma is off per connection, so related rows in iocs,
        notes, analyses, case_tags, and jobs are deleted explicitly here.

        Args:
            case_id: Case ID to delete.

        Returns:
            True if the case existed and was deleted.
        """
        from app.agents.evidence import EvidenceService

        EvidenceService(self)  # Ensure the trusted deletion policy is current.
        conn = self._get_conn()
        try:
            deleted = self._delete_case_rows(conn, case_id)
            conn.commit()
            logger.info("Deleted case and related data: %s", case_id)
            return deleted
        except Exception as e:
            conn.rollback()
            logger.error("Failed to delete case %s: %s", case_id, e)
            return False
        finally:
            conn.close()

    @staticmethod
    def _delete_case_rows(conn: sqlite3.Connection, case_id: str) -> bool:
        """Delete case children on a caller-owned connection and transaction."""
        # FK pragma is off (INSERT OR REPLACE in save_analysis would
        # cascade-wipe children if enabled) -> delete related rows explicitly.
        conn.execute("DELETE FROM iocs WHERE analysis_id IN (SELECT id FROM analyses WHERE case_id = ?)", (case_id,))
        conn.execute(
            "DELETE FROM notes WHERE case_id = ? OR analysis_id IN (SELECT id FROM analyses WHERE case_id = ?)",
            (case_id, case_id),
        )
        conn.execute("DELETE FROM analyses WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM case_tags WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM jobs WHERE case_id = ?", (case_id,))
        cur = conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        conn.execute(
            "DELETE FROM evidence_records WHERE (analysis_id,snapshot_id) IN "
            "(SELECT analysis_id,snapshot_id FROM evidence_snapshots WHERE case_id=?)",
            (case_id,),
        )
        conn.execute("DELETE FROM evidence_snapshots WHERE case_id=?", (case_id,))
        conn.execute("DELETE FROM agent_retries WHERE json_extract(response,'$.case_id')=?", (case_id,))
        return cur.rowcount > 0

    def clear_all(self) -> bool:
        """
        Clear all data from all tables. Use with caution.

        Returns:
            True if cleared successfully.
        """
        from app.agents.evidence import EvidenceService

        EvidenceService(self)
        conn = self._get_conn()
        try:
            conn.execute("DELETE FROM notes")
            conn.execute("DELETE FROM iocs")
            conn.execute("DELETE FROM analyses")
            conn.execute("DELETE FROM case_tags")
            conn.execute("DELETE FROM tags")
            conn.execute("DELETE FROM jobs")
            conn.execute("DELETE FROM cases")
            conn.execute("DELETE FROM evidence_records")
            conn.execute("DELETE FROM evidence_snapshots")
            conn.execute("DELETE FROM agent_retries")
            conn.execute("UPDATE agent_keys SET cases='[]'")
            conn.commit()
            logger.info("Cleared all case data from database")
            return True
        except Exception as e:
            logger.error("Failed to clear all data: %s", e)
            return False
        finally:
            conn.close()

    # ==================== Analysis Operations ====================

    def save_analysis(self, analysis: Analysis) -> str:
        """
        Save analysis to database.

        Args:
            analysis: Analysis object.

        Returns:
            Analysis ID.
        """
        if not analysis.id:
            analysis.id = str(uuid.uuid4())[:12]

        from app.agents.evidence import EvidenceService

        evidence = EvidenceService(self)
        conn = self._get_conn()
        try:
            # Compress JSON fields
            features_json = self._compress_json(analysis.features) if analysis.features else None
            osint_json = self._compress_json(_redact_stored_osint(analysis.osint)) if analysis.osint else None
            yara_json = self._compress_json(analysis.yara_results) if analysis.yara_results else None
            dns_json = self._compress_json(analysis.dns_analysis) if analysis.dns_analysis else None
            tls_json = self._compress_json(analysis.tls_analysis) if analysis.tls_analysis else None
            attack_mapping_json = self._compress_json(analysis.attack_mapping) if analysis.attack_mapping else None
            capture_metrics_json = self._compress_json(analysis.capture_metrics) if analysis.capture_metrics else None
            correlations_json = self._compress_json(analysis.correlations) if analysis.correlations else None
            attack_timeline_json = self._compress_json(analysis.attack_timeline) if analysis.attack_timeline else None
            session_artifacts_json = (
                self._compress_json(analysis.session_artifacts) if analysis.session_artifacts else None
            )

            params = (
                analysis.id,
                analysis.case_id,
                analysis.pcap_path,
                analysis.pcap_hash,
                analysis.packet_count,
                analysis.analyzed_at.isoformat(),
                features_json,
                osint_json,
                analysis.report,
                yara_json,
                dns_json,
                tls_json,
                attack_mapping_json,
                capture_metrics_json,
                correlations_json,
                attack_timeline_json,
                session_artifacts_json,
                # Bound to the DO UPDATE branch only: a first insert leaves
                # report_updated_at NULL ("no rewrite since analysis").
                datetime.now(timezone.utc).isoformat(),
            )
            conn.execute(
                """
                INSERT INTO analyses
                (id, case_id, pcap_path, pcap_hash, packet_count, analyzed_at,
                 features_json, osint_json, report_md, yara_json, dns_json, tls_json,
                 attack_mapping_json, capture_metrics_json, correlations_json,
                 attack_timeline_json, session_artifacts_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    -- Evaluated against the pre-update row: the stamp moves only
                    -- when the narrative text actually changed.
                    report_updated_at = CASE
                        WHEN COALESCE(analyses.report_md, '') = COALESCE(excluded.report_md, '')
                        THEN analyses.report_updated_at
                        ELSE ?
                    END,
                    case_id = excluded.case_id,
                    pcap_path = excluded.pcap_path,
                    pcap_hash = excluded.pcap_hash,
                    packet_count = excluded.packet_count,
                    analyzed_at = excluded.analyzed_at,
                    features_json = excluded.features_json,
                    osint_json = excluded.osint_json,
                    report_md = excluded.report_md,
                    yara_json = excluded.yara_json,
                    dns_json = excluded.dns_json,
                    tls_json = excluded.tls_json,
                    attack_mapping_json = excluded.attack_mapping_json,
                    capture_metrics_json = excluded.capture_metrics_json,
                    correlations_json = excluded.correlations_json,
                    attack_timeline_json = excluded.attack_timeline_json,
                    session_artifacts_json = excluded.session_artifacts_json
                """,
                params,
            )

            # Save IOCs as a replacement set for this analysis ID.
            conn.execute("DELETE FROM iocs WHERE analysis_id = ?", (analysis.id,))
            conn.executemany(
                """
                INSERT OR IGNORE INTO iocs (analysis_id, ioc_type, value, context, severity)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (analysis.id, ioc.ioc_type.value, ioc.value, ioc.context, ioc.severity.value)
                    for ioc in analysis.iocs
                ],
            )

            evidence.capture(
                analysis, provenance=(analysis.session_artifacts or {}).get("evidence_provenance"), connection=conn
            )
            conn.commit()
            logger.info("Saved analysis: %s", analysis.id)
            return analysis.id
        finally:
            conn.close()

    def get_analysis(self, analysis_id: str) -> Analysis | None:
        """
        Get analysis by ID.

        Args:
            analysis_id: Analysis ID.

        Returns:
            Analysis object or None.
        """
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
            if not row:
                return None

            return self._row_to_analysis(dict(row), conn)
        finally:
            conn.close()

    def analysis_exists(self, analysis_id: str) -> bool:
        """Cheap existence check that does not load or decompress the analysis."""
        conn = self._get_conn()
        try:
            return conn.execute("SELECT 1 FROM analyses WHERE id = ?", (analysis_id,)).fetchone() is not None
        finally:
            conn.close()

    # ==================== IOC Operations ====================

    def extract_iocs(self, analysis: Analysis) -> list[IOC]:
        """
        Extract IOCs from analysis results.

        Args:
            analysis: Analysis object.

        Returns:
            List of extracted IOCs.
        """
        iocs = []
        artifacts = analysis.features.get("artifacts", {})

        iocs.extend(
            IOC(ioc_type=IOCType.IP, value=ip, context="Extracted from PCAP") for ip in artifacts.get("ips", [])
        )
        iocs.extend(
            IOC(ioc_type=IOCType.DOMAIN, value=domain, context="Extracted from PCAP")
            for domain in artifacts.get("domains", [])
        )
        iocs.extend(
            IOC(ioc_type=IOCType.HASH, value=value, context="Carved file hash") for value in artifacts.get("hashes", [])
        )
        iocs.extend(
            IOC(ioc_type=IOCType.JA3, value=value, context="TLS fingerprint") for value in artifacts.get("ja3", [])
        )

        return iocs

    def search_iocs(self, value: str, ioc_type: IOCType | None = None) -> list[tuple[IOC, Case]]:
        """
        Search IOCs across all cases.

        Args:
            value: Value to search.
            ioc_type: Optional IOC type filter.

        Returns:
            List of (IOC, Case) tuples.
        """
        conn = self._get_conn()
        try:
            escaped_value = self._escape_like(value)
            query = """
                SELECT i.*, a.case_id, c.title as case_title
                FROM iocs i
                JOIN analyses a ON i.analysis_id = a.id
                JOIN cases c ON a.case_id = c.id
                WHERE i.value LIKE ? ESCAPE '\\'
            """
            params: list[Any] = [f"%{escaped_value}%"]

            if ioc_type:
                query += " AND i.ioc_type = ?"
                params.append(ioc_type.value)

            query += " LIMIT 100"

            rows = conn.execute(query, params).fetchall()
            results = []
            for row in rows:
                ioc = IOC(
                    id=row["id"],
                    ioc_type=IOCType.from_str(row["ioc_type"]),
                    value=row["value"],
                    context=row["context"] or "",
                    severity=Severity.from_str(row["severity"] or "medium"),
                )
                case = Case(id=row["case_id"], title=row["case_title"])
                results.append((ioc, case))

            return results
        finally:
            conn.close()

    # ==================== Note Operations ====================

    def add_note(self, case_id: str, content: str, analysis_id: str | None = None) -> int:
        """
        Add note to case.

        Args:
            case_id: Case ID.
            content: Note content.
            analysis_id: Optional analysis ID.

        Returns:
            Note ID.
        """
        conn = self._get_conn()
        try:
            cursor = conn.execute(
                """
                INSERT INTO notes (case_id, analysis_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (case_id, analysis_id, content, datetime.now().isoformat()),
            )
            conn.commit()
            return cursor.lastrowid or 0
        finally:
            conn.close()

    def update_note(self, note_id: int, content: str) -> None:
        """Update existing note."""
        conn = self._get_conn()
        try:
            conn.execute(
                "UPDATE notes SET content = ?, updated_at = ? WHERE id = ?",
                (content, datetime.now().isoformat(), note_id),
            )
            conn.commit()
        finally:
            conn.close()

    def delete_note(self, note_id: int) -> None:
        """Delete note."""
        conn = self._get_conn()
        try:
            conn.execute("DELETE FROM notes WHERE id = ?", (note_id,))
            conn.commit()
        finally:
            conn.close()

    # ==================== Tag Operations ====================

    def add_tag(self, case_id: str, tag: str) -> None:
        """Add tag to case."""
        conn = self._get_conn()
        try:
            self._add_tag_internal(conn, case_id, tag)
            conn.commit()
        finally:
            conn.close()

    def remove_tag(self, case_id: str, tag: str) -> None:
        """Remove tag from case."""
        conn = self._get_conn()
        try:
            tag_row = conn.execute("SELECT id FROM tags WHERE name = ?", (tag,)).fetchone()
            if tag_row:
                conn.execute("DELETE FROM case_tags WHERE case_id = ? AND tag_id = ?", (case_id, tag_row["id"]))
                conn.commit()
        finally:
            conn.close()

    def list_tags(self) -> list[str]:
        """List all tags."""
        conn = self._get_conn()
        try:
            rows = conn.execute("SELECT DISTINCT name FROM tags ORDER BY name").fetchall()
            return [row["name"] for row in rows]
        finally:
            conn.close()

    # ==================== Helper Methods ====================

    @staticmethod
    def _escape_like(value: str) -> str:
        """Escape special characters for SQL LIKE queries (%, _, \\)."""
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def _add_tag_internal(self, conn: sqlite3.Connection, case_id: str, tag: str) -> None:
        """Add tag internally within a transaction."""
        # Ensure tag exists
        conn.execute("INSERT OR IGNORE INTO tags (name) VALUES (?)", (tag,))
        tag_row = conn.execute("SELECT id FROM tags WHERE name = ?", (tag,)).fetchone()
        if tag_row:
            conn.execute("INSERT OR IGNORE INTO case_tags (case_id, tag_id) VALUES (?, ?)", (case_id, tag_row["id"]))

    def _get_case_tags(self, conn: sqlite3.Connection, case_id: str) -> list[str]:
        """Get tags for a case."""
        rows = conn.execute(
            """
            SELECT t.name FROM tags t
            JOIN case_tags ct ON t.id = ct.tag_id
            WHERE ct.case_id = ?
            """,
            (case_id,),
        ).fetchall()
        return [row["name"] for row in rows]

    def _get_case_analyses(self, conn: sqlite3.Connection, case_id: str) -> list[Analysis]:
        """Get analyses for a case."""
        rows = conn.execute("SELECT * FROM analyses WHERE case_id = ?", (case_id,)).fetchall()
        if not rows:
            return []

        analysis_ids = [row["id"] for row in rows]
        placeholders = ",".join("?" for _ in analysis_ids)
        ioc_rows = conn.execute(
            f"SELECT * FROM iocs WHERE analysis_id IN ({placeholders}) ORDER BY id",
            analysis_ids,
        ).fetchall()
        iocs_by_analysis: dict[str, list[IOC]] = {analysis_id: [] for analysis_id in analysis_ids}
        for row in ioc_rows:
            iocs_by_analysis[row["analysis_id"]].append(self._row_to_ioc(row))
        return [self._row_to_analysis(dict(row), conn, iocs=iocs_by_analysis[row["id"]]) for row in rows]

    def _get_case_notes(self, conn: sqlite3.Connection, case_id: str) -> list[Note]:
        """Get notes for a case."""
        rows = conn.execute("SELECT * FROM notes WHERE case_id = ? ORDER BY created_at DESC", (case_id,)).fetchall()
        return [self._row_to_note(dict(row)) for row in rows]

    def _row_to_case(self, row: dict) -> Case:
        """Convert database row to Case object."""
        created_at = row.get("created_at")
        updated_at = row.get("updated_at")
        closed_at = row.get("closed_at")

        if isinstance(created_at, str):
            created_at = datetime.fromisoformat(created_at)
        if isinstance(updated_at, str):
            updated_at = datetime.fromisoformat(updated_at)
        if isinstance(closed_at, str):
            closed_at = datetime.fromisoformat(closed_at)

        return Case(
            id=row["id"],
            title=row["title"],
            description=row.get("description") or "",
            status=CaseStatus.from_str(row.get("status", "open")),
            severity=Severity.from_str(row.get("severity", "medium")),
            created_at=created_at or datetime.now(),
            updated_at=updated_at or datetime.now(),
            closed_at=closed_at,
        )

    def _row_to_analysis(
        self,
        row: dict,
        conn: sqlite3.Connection,
        *,
        iocs: list[IOC] | None = None,
    ) -> Analysis:
        """Convert database row to Analysis object."""
        analyzed_at = row.get("analyzed_at")
        if isinstance(analyzed_at, str):
            analyzed_at = datetime.fromisoformat(analyzed_at)
        report_updated_at = row.get("report_updated_at")
        if isinstance(report_updated_at, str):
            try:
                report_updated_at = datetime.fromisoformat(report_updated_at)
            except ValueError:
                report_updated_at = None

        # Decompress JSON fields
        features = self._decompress_json(row.get("features_json")) or {}
        osint = _redact_stored_osint(self._decompress_json(row.get("osint_json")) or {})
        yara_results = self._decompress_json(row.get("yara_json"))
        dns_analysis = self._decompress_json(row.get("dns_json"))
        tls_analysis = self._decompress_json(row.get("tls_json"))
        attack_mapping = self._decompress_json(row.get("attack_mapping_json"))
        capture_metrics = self._decompress_json(row.get("capture_metrics_json"))
        correlations = self._decompress_json(row.get("correlations_json")) or []
        attack_timeline = self._decompress_json(row.get("attack_timeline_json")) or []
        session_artifacts = self._decompress_json(row.get("session_artifacts_json"))

        if iocs is None:
            ioc_rows = conn.execute("SELECT * FROM iocs WHERE analysis_id = ? ORDER BY id", (row["id"],)).fetchall()
            iocs = [self._row_to_ioc(ioc_row) for ioc_row in ioc_rows]

        return Analysis(
            id=row["id"],
            case_id=row.get("case_id") or "",
            pcap_path=row.get("pcap_path") or "",
            pcap_hash=row.get("pcap_hash") or "",
            packet_count=row.get("packet_count") or 0,
            analyzed_at=analyzed_at or datetime.now(timezone.utc),
            features=features,
            osint=osint,
            report=row.get("report_md") or "",
            yara_results=yara_results,
            dns_analysis=dns_analysis,
            tls_analysis=tls_analysis,
            attack_mapping=attack_mapping,
            capture_metrics=capture_metrics,
            correlations=correlations,
            attack_timeline=attack_timeline,
            session_artifacts=session_artifacts,
            iocs=iocs,
            report_updated_at=report_updated_at if isinstance(report_updated_at, datetime) else None,
        )

    @staticmethod
    def _row_to_ioc(row: sqlite3.Row) -> IOC:
        """Convert a database row to an IOC object."""
        return IOC(
            id=row["id"],
            ioc_type=IOCType.from_str(row["ioc_type"]),
            value=row["value"],
            context=row["context"] or "",
            severity=Severity.from_str(row["severity"] or "medium"),
        )

    def _row_to_note(self, row: dict) -> Note:
        """Convert database row to Note object."""
        created_at = row.get("created_at")
        updated_at = row.get("updated_at")

        if isinstance(created_at, str):
            created_at = datetime.fromisoformat(created_at)
        if isinstance(updated_at, str):
            updated_at = datetime.fromisoformat(updated_at)

        return Note(
            id=row["id"],
            content=row.get("content") or "",
            created_at=created_at or datetime.now(),
            updated_at=updated_at,
        )

    @staticmethod
    def _strict_json_value(value: Any) -> Any:
        """Convert non-finite and NumPy scalar values before strict JSON encoding."""
        if isinstance(value, dict):
            return {key: CaseRepository._strict_json_value(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [CaseRepository._strict_json_value(item) for item in value]
        if isinstance(value, np.bool_):
            return bool(value)
        if isinstance(value, np.integer):
            return int(value)
        if isinstance(value, np.floating):
            value = float(value)
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return value

    def _compress_json(self, data: dict | list | None) -> bytes | None:
        """Compress JSON data using strict JSON numbers."""
        if data is None:
            return None
        payload = json.dumps(self._strict_json_value(data), separators=(",", ":"), allow_nan=False).encode("utf-8")
        return gzip.compress(payload, compresslevel=JSON_COMPRESSION_LEVEL, mtime=0)

    def _decompress_json(self, data: bytes | None) -> dict | list | None:
        """Decompress JSON data."""
        if data is None:
            return None
        try:
            json_str = gzip.decompress(data).decode("utf-8")
            return json.loads(json_str)
        except Exception:
            # Try without decompression (for backwards compatibility)
            try:
                if isinstance(data, bytes):
                    return json.loads(data.decode("utf-8"))
                return json.loads(data)
            except Exception:
                return None

    def get_statistics(self) -> dict[str, Any]:
        """Get repository statistics."""
        conn = self._get_conn()
        try:
            cases_count = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
            analyses_count = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
            iocs_count = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]

            by_status = {}
            for row in conn.execute("SELECT status, COUNT(*) as cnt FROM cases GROUP BY status").fetchall():
                by_status[row["status"]] = row["cnt"]

            return {
                "total_cases": cases_count,
                "total_analyses": analyses_count,
                "total_iocs": iocs_count,
                "by_status": by_status,
            }
        finally:
            conn.close()

    # ==================== Job CRUD ====================

    def create_job(self, job: Job) -> str:
        if not job.id:
            job.id = f"j_{uuid.uuid4().hex[:8]}"
        conn = self._get_conn()
        try:
            conn.execute(
                """
                INSERT INTO jobs (id, case_id, pcap_path, options_json, status,
                                  progress_stage, progress_done, progress_total,
                                  progress_percent, progress_message,
                                  submitted_at, heartbeat_at, owner_token)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job.id,
                    job.case_id,
                    job.pcap_path,
                    job.options_json,
                    job.status.value,
                    job.progress_stage,
                    job.progress_done,
                    job.progress_total,
                    job.progress_percent,
                    job.progress_message,
                    job.submitted_at.isoformat(),
                    datetime.now().isoformat(),
                    job.owner_token,
                ),
            )
            conn.commit()
            return job.id
        finally:
            conn.close()

    def get_job(self, job_id: str) -> Job | None:
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                return None
            return Job.from_dict(dict(row))
        finally:
            conn.close()

    def list_jobs(
        self,
        *,
        case_id: str | None = None,
        statuses: list[JobStatus] | None = None,
        limit: int = 100,
    ) -> list[Job]:
        """List recent jobs, optionally scoped to a case and lifecycle states."""
        clauses: list[str] = []
        params: list[Any] = []
        if case_id:
            clauses.append("case_id = ?")
            params.append(case_id)
        if statuses:
            placeholders = ", ".join("?" for _ in statuses)
            clauses.append(f"status IN ({placeholders})")  # noqa: S608 - placeholders only
            params.extend(status.value for status in statuses)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 1000)))
        conn = self._get_conn()
        try:
            rows = conn.execute(
                f"SELECT * FROM jobs {where} ORDER BY submitted_at DESC LIMIT ?",  # noqa: S608 - fixed clauses
                params,
            ).fetchall()
            return [Job.from_dict(dict(row)) for row in rows]
        finally:
            conn.close()

    def update_job_status(
        self,
        job_id: str,
        status: JobStatus,
        error_code: str | None = None,
        error_detail: str | None = None,
        result_json: bytes | None = None,
    ) -> bool:
        """Move a job to ``status`` without ever leaving a terminal state.

        Terminal writes (done/failed/cancelled) are compare-and-set: they only
        apply while the job is still queued or running, so a late writer cannot
        overwrite an earlier terminal outcome. A job that already finished is
        likewise never moved back to running.

        Args:
            job_id: Job to update.
            status: Target lifecycle state.
            error_code: Machine-readable failure code (terminal states).
            error_detail: Human-readable failure detail (terminal states).
            result_json: Result payload (terminal states).

        Returns:
            True when a row changed; False when the job is missing or was
            already terminal.
        """
        now = datetime.now().isoformat()
        conn = self._get_conn()
        try:
            if status == JobStatus.RUNNING:
                cur = conn.execute(
                    "UPDATE jobs SET status=?, started_at=?, heartbeat_at=? "
                    "WHERE id=? AND status IN ('queued','running')",
                    (status.value, now, now, job_id),
                )
            elif status in (JobStatus.DONE, JobStatus.FAILED, JobStatus.CANCELLED):
                cur = conn.execute(
                    """UPDATE jobs SET status=?, finished_at=?, error_code=?,
                                        error_detail=?, result_json=?
                       WHERE id=? AND status IN ('queued','running')""",
                    (status.value, now, error_code, error_detail, result_json, job_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE jobs SET status=? WHERE id=? AND status IN ('queued','running')", (status.value, job_id)
                )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def start_job_if_queued(self, job_id: str, owner_token: str | None = None) -> bool:
        """Atomically flip a QUEUED job to RUNNING; False if it is missing or no longer queued.

        Args:
            job_id: Job to start.
            owner_token: Identity of the process running the job. When given it
                replaces the dispatcher's token so restart recovery can tell
                whose job this is; ``None`` keeps whatever is stored.
        """
        now = datetime.now().isoformat()
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET status='running', started_at=?, heartbeat_at=?, "
                "owner_token=COALESCE(?, owner_token) WHERE id=? AND status='queued'",
                (now, now, owner_token, job_id),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def claim_queued_job(self, job_id: str, owner_token: str, *, expected_owner: str | None) -> bool:
        """Atomically hand a still-QUEUED job to a new dispatcher.

        Args:
            job_id: Job to adopt.
            owner_token: The adopting process's token.
            expected_owner: Owner the caller observed (``None`` for legacy rows);
                the claim fails if another process changed it in the meantime.

        Returns:
            True when this call took ownership.
        """
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET owner_token=? WHERE id=? AND status='queued' AND owner_token IS ?",
                (owner_token, job_id, expected_owner),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def cancel_job_if_queued(self, job_id: str) -> bool:
        """Atomically cancel a job only while it is still QUEUED; False if missing or already started."""
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET status='cancelled', finished_at=?, error_code=NULL, error_detail=NULL, "
                "result_json=NULL WHERE id=? AND status='queued'",
                (datetime.now().isoformat(), job_id),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def complete_job(self, job_id: str, result_json: bytes, *, only_active: bool = True) -> bool:
        """Mark a job done and reconcile its progress in one atomic write.

        Skipped stages never emit progress events, so a finished job would
        otherwise freeze at its last snapshot (e.g. 50%).

        The write is compare-and-set: it only applies while the job is still
        queued or running, so a late ``done`` cannot resurrect a job that was
        already failed or cancelled (for example by restart recovery).

        Args:
            job_id: Job to finish.
            result_json: Serialized result payload.
            only_active: Retained for call-site compatibility; the write is
                always conditional on an active job.

        Returns:
            True when the job was marked done by this call.
        """
        del only_active  # always enforced
        now = datetime.now().isoformat()
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET status='done', finished_at=?, heartbeat_at=?, error_code=NULL, "
                "error_detail=NULL, result_json=?, progress_stage='Complete', progress_done=progress_total, "
                "progress_percent=100, progress_message='All stages completed' "
                "WHERE id=? AND status IN ('queued','running')",
                (now, now, result_json, job_id),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def fail_job_if_active(
        self,
        job_id: str,
        error_code: str,
        error_detail: str | None = None,
        *,
        from_status: JobStatus | None = None,
        stale_before: datetime | None = None,
        owner_token: str | None = None,
    ) -> bool:
        """Compare-and-set a queued/running job to FAILED.

        The optional guards are re-checked inside the UPDATE so recovery never
        fails a job that changed between the caller's read and this write.

        Args:
            job_id: Job to fail.
            error_code: Machine-readable failure code.
            error_detail: Human-readable failure detail.
            from_status: Only fail the job while it is in exactly this state.
            stale_before: Only fail the job if its heartbeat is older than this
                (naive local time, matching how heartbeats are written).
            owner_token: Only fail the job if it is still held by this owner.

        Returns:
            True when the job was marked failed by this call.
        """
        clauses = ["id=?"]
        params: list[Any] = [datetime.now().isoformat(), error_code, error_detail, job_id]
        if from_status is not None:
            clauses.append("status=?")
            params.append(from_status.value)
        else:
            clauses.append("status IN ('queued','running')")
        if stale_before is not None:
            clauses.append("(heartbeat_at IS NULL OR heartbeat_at < ?)")
            params.append(stale_before.isoformat())
        if owner_token is not None:
            clauses.append("owner_token=?")
            params.append(owner_token)
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET status='failed', finished_at=?, error_code=?, error_detail=? "  # noqa: S608 - fixed clauses
                f"WHERE {' AND '.join(clauses)}",
                params,
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def update_job_progress(
        self,
        job_id: str,
        stage: str,
        done: int,
        total: int,
        progress_percent: int = 0,
        progress_message: str | None = None,
    ) -> None:
        conn = self._get_conn()
        try:
            conn.execute(
                "UPDATE jobs SET progress_stage=?, progress_done=?, progress_total=?, "
                "progress_percent=?, progress_message=?, heartbeat_at=? WHERE id=?",
                (
                    stage,
                    done,
                    total,
                    max(0, min(int(progress_percent), 100)),
                    progress_message,
                    datetime.now().isoformat(),
                    job_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def update_job_stage(
        self,
        job_id: str,
        stage: str,
        progress_percent: int = 0,
        progress_message: str | None = None,
    ) -> None:
        """Update active-stage detail without rewriting the completed-stage counter."""
        conn = self._get_conn()
        try:
            conn.execute(
                "UPDATE jobs SET progress_stage=?, progress_percent=?, progress_message=?, heartbeat_at=? WHERE id=?",
                (
                    stage,
                    max(0, min(int(progress_percent), 100)),
                    progress_message,
                    datetime.now().isoformat(),
                    job_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def complete_job_stage(self, job_id: str, stage: str, progress_message: str | None = None) -> None:
        """Atomically finish one stage so parallel workers cannot lose increments."""
        conn = self._get_conn()
        try:
            conn.execute(
                "UPDATE jobs SET progress_stage=?, "
                "progress_done=MIN(progress_done + 1, progress_total), progress_percent=100, "
                "progress_message=?, heartbeat_at=? WHERE id=?",
                (stage, progress_message, datetime.now().isoformat(), job_id),
            )
            conn.commit()
        finally:
            conn.close()

    def touch_job_heartbeat(self, job_id: str) -> bool:
        """Refresh a job's liveness stamp.

        Returns:
            True while the job is still active; False once it is missing or
            terminal, which tells a heartbeat loop it can stop.
        """
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET heartbeat_at=? WHERE id=? AND status IN ('queued','running')",
                (datetime.now().isoformat(), job_id),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def find_stale_running_jobs(self, stale_after_seconds: int = 120) -> list[Job]:
        cutoff = (datetime.now() - timedelta(seconds=stale_after_seconds)).isoformat()
        conn = self._get_conn()
        try:
            rows = conn.execute(
                "SELECT * FROM jobs WHERE status='running' AND (heartbeat_at IS NULL OR heartbeat_at < ?)",
                (cutoff,),
            ).fetchall()
            return [Job.from_dict(dict(r)) for r in rows]
        finally:
            conn.close()

    def count_active_jobs(self) -> int:
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued', 'running')").fetchone()
            return int(row[0])
        finally:
            conn.close()
