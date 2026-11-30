"""Auditable, expiring suppression rules applied at finding read time."""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.contracts.findings import Finding


class FindingStore:
    """Finding disposition methods mixed into the case repository."""

    def mark_finding_benign(
        self,
        *,
        analysis_id: str,
        finding_id: str,
        scope: str,
        reason: str,
        actor: str,
        entity_type: str | None = None,
        entity_value: str | None = None,
        expires_at: datetime | None = None,
    ) -> dict:
        """Create a benign rule and append an audit receipt in one transaction."""
        reason = reason.strip() if isinstance(reason, str) else ""
        actor = actor.strip() if isinstance(actor, str) else ""
        if not reason or len(reason) > 2000:
            raise ValueError("Suppression reason is required and must be at most 2000 characters")
        if not actor or len(actor) > 200:
            raise ValueError("Suppression actor is required")
        if scope not in {"finding", "entity", "detector_entity"}:
            raise ValueError("Invalid suppression scope")
        if expires_at is not None:
            if expires_at.tzinfo is None or expires_at.utcoffset() is None:
                raise ValueError("Suppression expiry must include a timezone")
            expires_at = expires_at.astimezone(timezone.utc)
            if expires_at <= datetime.now(timezone.utc):
                raise ValueError("Suppression expiry must be in the future")
        analysis = self.get_analysis(analysis_id)
        if analysis is None:
            raise LookupError("Analysis not found")
        finding = next((item for item in analysis.findings if item.id == finding_id), None)
        if finding is None:
            raise LookupError("Finding not found")
        if scope != "finding":
            if not entity_type or not entity_value or entity_value not in finding.entities.get(entity_type, []):
                raise ValueError("Suppression entity must belong to the finding")
        now = datetime.now(timezone.utc).isoformat()
        values = (
            scope,
            analysis_id if scope == "finding" else None,
            finding_id if scope == "finding" else None,
            finding.detector if scope == "detector_entity" else None,
            entity_type if scope != "finding" else None,
            entity_value if scope != "finding" else None,
            reason,
            actor,
            now,
            expires_at.isoformat() if expires_at else None,
        )
        conn = self._get_conn()
        try:
            cursor = conn.execute(
                "INSERT INTO finding_suppressions "
                "(scope,analysis_id,finding_id,detector,entity_type,entity_value,reason,actor,created_at,expires_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                values,
            )
            suppression_id = cursor.lastrowid
            conn.execute(
                "INSERT INTO finding_suppression_audit (suppression_id,action,actor,reason,at,scope,"
                "analysis_id,finding_id,"
                "detector,entity_type,entity_value,expires_at) VALUES (?,'mark_benign',?,?,?,?,?,?,?,?,?,?)",
                (
                    suppression_id,
                    actor,
                    reason,
                    now,
                    scope,
                    analysis_id,
                    finding_id,
                    finding.detector,
                    entity_type if scope != "finding" else None,
                    entity_value if scope != "finding" else None,
                    expires_at.isoformat() if expires_at else None,
                ),
            )
            conn.commit()
            return {
                "id": suppression_id,
                "scope": scope,
                "actor": actor,
                "reason": reason,
                "created_at": now,
                "expires_at": expires_at.isoformat() if expires_at else None,
            }
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def list_finding_suppression_audit(self, suppression_id: int) -> list[dict]:
        """Return the immutable audit events for one disposition."""
        conn = self._get_conn()
        try:
            rows = conn.execute(
                "SELECT id,suppression_id,action,actor,reason,at,scope,analysis_id,finding_id,detector,entity_type,"
                "entity_value,expires_at FROM finding_suppression_audit "
                "WHERE suppression_id=? ORDER BY id",
                (suppression_id,),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def _apply_finding_suppressions(
        self, conn: sqlite3.Connection, analysis_id: str, findings: list[Finding], *, at: datetime | None = None
    ) -> list[Finding]:
        """Overlay matching active rules without changing persisted detector verdicts."""
        if not findings:
            return findings
        now = (at or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        rows = conn.execute(
            "SELECT * FROM finding_suppressions WHERE expires_at IS NULL OR expires_at > ? ORDER BY id DESC",
            (now,),
        ).fetchall()
        result = []
        for finding in findings:
            match = next(
                (
                    row
                    for row in rows
                    if (
                        row["scope"] == "finding"
                        and row["analysis_id"] == analysis_id
                        and row["finding_id"] == finding.id
                    )
                    or (
                        row["scope"] in {"entity", "detector_entity"}
                        and row["entity_value"] in finding.entities.get(row["entity_type"], [])
                        and (row["scope"] == "entity" or row["detector"] == finding.detector)
                    )
                ),
                None,
            )
            result.append(
                replace(finding, suppressed=bool(match), suppression_reason=match["reason"] if match else None)
            )
        return result
