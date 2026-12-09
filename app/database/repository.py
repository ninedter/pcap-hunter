"""Repository layer for Case Management database operations."""

from __future__ import annotations

import logging
import os
import sqlite3
from pathlib import Path

from app.contracts.blobs import redact_stored_osint as _redact_stored_osint
from app.database.analysis_store import (
    JSON_COMPRESSION_LEVEL as JSON_COMPRESSION_LEVEL,
)
from app.database.analysis_store import (
    AnalysisStore,
)
from app.database.analysis_store import (
    _flow_count_cache as _flow_count_cache,
)
from app.database.case_store import CaseStore
from app.database.connection import connect_sqlite
from app.database.finding_store import FindingStore
from app.database.job_store import JobLease, JobStore
from app.database.migrations import migrate_cases_db, migrate_combined_db
from app.database.models import Case, Job

logger = logging.getLogger(__name__)

_OSINT_REDACTION_VERSION = 1
_OSINT_REDACTION_BATCH_SIZE = 200


class CaseRepository(CaseStore, AnalysisStore, JobStore, FindingStore):
    """Repository for case management CRUD operations."""

    def __init__(self, db_path: str | None = None, *, job_lease: JobLease | None = None):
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
        self._job_lease = job_lease

    def create_case_with_jobs(self, case: Case, jobs: list[Job], queue_depth: int) -> list[str]:
        """Publish a workbench case and every job together after reserving capacity."""
        conn = self._get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._check_capacity(conn, len(jobs), queue_depth)
            self._insert_case(conn, case)
            for job in jobs:
                self._insert_job(conn, job)
            conn.commit()
            return [job.id for job in jobs]
        finally:
            conn.close()

    def _get_conn(self) -> sqlite3.Connection:
        """Get database connection."""
        conn = connect_sqlite(self._db_path)
        try:
            self._refresh_expired_iocs(conn)
        except sqlite3.OperationalError as exc:
            conn.rollback()
            if "locked" in str(exc) or "busy" in str(exc):
                # Another connection holds the write lock; it or a later reader applies the expiry.
                logger.debug("IOC expiry refresh deferred: database busy. Serving the last committed grades.")
            else:
                logger.warning("IOC expiry refresh deferred. Serving the last committed grades.", exc_info=True)
        except Exception:
            conn.rollback()
            logger.warning("IOC expiry refresh deferred. Serving the last committed grades.", exc_info=True)
        except BaseException:
            conn.close()
            raise
        return conn

    def _init_schema(self):
        """Migrate the case store before exposing it to other components."""
        conn = connect_sqlite(self._db_path)
        try:
            shared = os.getenv("PCAP_HUNTER_API_DB_PATH")
            migrate = (
                migrate_combined_db
                if shared and Path(shared).expanduser().resolve() == self._db_path.expanduser().resolve()
                else migrate_cases_db
            )
            migrate(conn, redact_legacy=lambda: self._migrate_stored_osint(conn))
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
