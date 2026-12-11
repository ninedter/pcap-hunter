"""Case Store operations behind the CaseRepository facade."""

from __future__ import annotations

import logging
import sqlite3
import uuid
from datetime import UTC, datetime
from typing import Any

from app.database.models import (
    AnalysisSummary,
    Case,
    CaseStatus,
    Note,
    Severity,
)

logger = logging.getLogger(__name__)


def prune_stix_versions(conn: sqlite3.Connection, removed: list[tuple[str, str]] | None = None) -> int:
    """Delete IOC feed STIX version rows that no remaining IOC row corresponds to.

    Args:
        conn: Connection inside the caller's transaction.
        removed: ``(ioc_type, value)`` pairs whose IOC rows the caller just deleted. Only those
            indicators are checked. ``None`` checks every ledger row.

    Returns:
        Number of ledger rows deleted.
    """
    from app.utils.stix_export import feed_indicator_id

    if removed is None:
        live = {
            (feed_indicator_id(row[1]), row[0]) for row in conn.execute("SELECT DISTINCT ioc_type, value FROM iocs")
        }
        stale = [
            (row[0], row[1])
            for row in conn.execute("SELECT indicator_id, ioc_type FROM ioc_stix_versions")
            if (row[0], row[1]) not in live
        ]
    else:
        stale = [
            (feed_indicator_id(value), ioc_type)
            for ioc_type, value in set(removed)
            if conn.execute("SELECT 1 FROM iocs WHERE ioc_type = ? AND value = ? LIMIT 1", (ioc_type, value)).fetchone()
            is None
        ]
    if not stale:
        return 0
    cursor = conn.executemany("DELETE FROM ioc_stix_versions WHERE indicator_id = ? AND ioc_type = ?", stale)
    return cursor.rowcount


class CaseHasRunningJob(Exception):
    """An active worker owns this case."""


class CaseStore:
    """Case Store methods mixed into CaseRepository."""

    def create_case(self, case: Case) -> str:
        """
        Create a new case.

        Args:
            case: Case object to create.

        Returns:
            Generated case ID.
        """
        conn = self._get_conn()
        try:
            self._insert_case(conn, case)
            conn.commit()
            logger.info("Created case: %s", case.id)
            return case.id
        finally:
            conn.close()

    def _insert_case(self, conn: sqlite3.Connection, case: Case) -> None:
        if not case.id:
            case.id = str(uuid.uuid4())[:8]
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
                        analyzed_at=analyzed_at or datetime.now(UTC),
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

    def delete_idle_case(self, case_id: str, *, retire_inputs) -> bool:
        """Serialize the running-job check with worker claims and all case deletions."""
        conn = self._get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if not conn.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
                return False
            running = conn.execute(
                "SELECT id FROM jobs WHERE case_id=? AND status='running' LIMIT 1", (case_id,)
            ).fetchone()
            if running:
                raise CaseHasRunningJob(running[0])
            self._delete_case_rows(conn, case_id)
            jobs = conn.execute(
                "SELECT job_id FROM agent_capture_inputs WHERE case_id=? AND retired=1", (case_id,)
            ).fetchall()
            # Keep worker claims fenced while the launcher-visible inboxes are renamed.
            # The context restores their original names if the database commit fails.
            with retire_inputs([row[0] for row in jobs]):
                conn.commit()
            return True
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
        removed_iocs = conn.execute(
            "SELECT DISTINCT ioc_type, value FROM iocs "
            "WHERE analysis_id IN (SELECT id FROM analyses WHERE case_id = ?)",
            (case_id,),
        ).fetchall()
        conn.execute("DELETE FROM iocs WHERE analysis_id IN (SELECT id FROM analyses WHERE case_id = ?)", (case_id,))
        prune_stix_versions(conn, [(row[0], row[1]) for row in removed_iocs])
        conn.execute(
            "DELETE FROM notes WHERE case_id = ? OR analysis_id IN (SELECT id FROM analyses WHERE case_id = ?)",
            (case_id, case_id),
        )
        conn.execute("DELETE FROM analyses WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM case_tags WHERE case_id = ?", (case_id,))
        conn.execute(
            "INSERT OR IGNORE INTO agent_capture_inputs(job_id,case_id,pcap_path) "
            "SELECT id,case_id,pcap_path FROM jobs WHERE kind='agent_analysis' AND case_id=?",
            (case_id,),
        )
        conn.execute("DELETE FROM jobs WHERE case_id = ?", (case_id,))
        cur = conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        conn.execute(
            "DELETE FROM evidence_records WHERE (analysis_id,snapshot_id) IN "
            "(SELECT analysis_id,snapshot_id FROM evidence_snapshots WHERE case_id=?)",
            (case_id,),
        )
        conn.execute("DELETE FROM evidence_snapshots WHERE case_id=?", (case_id,))
        conn.execute(
            "UPDATE agent_keys SET cases=(SELECT json_group_array(value) FROM json_each(agent_keys.cases) "
            "WHERE value!=?) WHERE EXISTS (SELECT 1 FROM json_each(agent_keys.cases) WHERE value=?)",
            (case_id, case_id),
        )
        conn.execute("UPDATE agent_capture_inputs SET retired=1 WHERE case_id=?", (case_id,))
        conn.execute(
            "UPDATE agent_retries SET response=json_object('schema_version',1,'deleted',json('true'), "
            "'deleted_job',json_extract(response,'$.job_id')) "
            "WHERE operation='capture' AND json_valid(response) AND json_extract(response,'$.case_id')=?",
            (case_id,),
        )
        conn.execute(
            "DELETE FROM agent_retries WHERE json_valid(response) AND json_extract(response,'$.case_id')=?", (case_id,)
        )
        return cur.rowcount > 0

    def clear_all(self) -> bool:
        """
        Clear all data from all tables. Use with caution.

        Returns:
            True if cleared successfully.
        """
        conn = self._get_conn()
        try:
            conn.execute("DELETE FROM notes")
            conn.execute("DELETE FROM iocs")
            conn.execute("DELETE FROM ioc_stix_versions")
            conn.execute("DELETE FROM analyses")
            conn.execute("DELETE FROM case_tags")
            conn.execute("DELETE FROM tags")
            conn.execute("DELETE FROM jobs")
            conn.execute("DELETE FROM cases")
            conn.execute("DELETE FROM evidence_records")
            conn.execute("DELETE FROM evidence_snapshots")
            conn.execute("UPDATE agent_capture_inputs SET retired=1")
            conn.execute(
                "UPDATE agent_retries SET response=json_object('schema_version',1,'deleted',json('true'), "
                "'deleted_job',json_extract(response,'$.job_id')) "
                "WHERE operation='capture' AND json_extract(response,'$.job_id') IS NOT NULL"
            )
            conn.execute("DELETE FROM agent_retries WHERE operation!='capture'")
            conn.execute("UPDATE agent_keys SET cases='[]'")
            conn.commit()
            logger.info("Cleared all case data from database")
            return True
        except Exception as e:
            logger.error("Failed to clear all data: %s", e)
            return False
        finally:
            conn.close()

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
