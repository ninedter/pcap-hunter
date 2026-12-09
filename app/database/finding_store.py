"""Auditable, expiring suppression rules applied at finding read time."""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from datetime import UTC, datetime

from app.contracts.blobs import decode_blob
from app.contracts.findings import Finding
from app.database.ioc_severity import apply_finding_severities


def _matches(rule, analysis_id: str, finding: Finding) -> bool:
    if rule["scope"] == "finding":
        return rule["analysis_id"] == analysis_id and rule["finding_id"] == finding.id
    return rule["entity_value"] in finding.entities.get(rule["entity_type"], []) and (
        rule["scope"] == "entity" or rule["detector"] == finding.detector
    )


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
            expires_at = expires_at.astimezone(UTC)
            if expires_at <= datetime.now(UTC):
                raise ValueError("Suppression expiry must be in the future")
        analysis = self.get_analysis(analysis_id)
        if analysis is None:
            raise LookupError("Analysis not found")
        finding = next((item for item in analysis.findings if item.id == finding_id), None)
        if finding is None:
            raise LookupError("Finding not found")
        if scope != "finding" and (
            not entity_type or not entity_value or entity_value not in finding.entities.get(entity_type, [])
        ):
            raise ValueError("Suppression entity must belong to the finding")
        now = datetime.now(UTC).isoformat()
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
            rule = conn.execute("SELECT * FROM finding_suppressions WHERE id=?", (suppression_id,)).fetchone()
            self._refresh_rule_iocs(conn, rule)
            if rule["expires_at"]:
                conn.execute(
                    "INSERT INTO agent_state(name,value) VALUES (?,?)",
                    (f"ioc_expiry:{suppression_id}", rule["expires_at"]),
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
        now = (at or datetime.now(UTC)).astimezone(UTC).isoformat()
        rows = conn.execute(
            "SELECT * FROM finding_suppressions WHERE expires_at IS NULL OR expires_at > ? ORDER BY id DESC",
            (now,),
        ).fetchall()
        result = []
        for finding in findings:
            match = next((rule for rule in rows if _matches(rule, analysis_id, finding)), None)
            result.append(
                replace(finding, suppressed=bool(match), suppression_reason=match["reason"] if match else None)
            )
        return result

    @staticmethod
    def _schedule_ioc_expiries(conn: sqlite3.Connection, at: datetime) -> None:
        """Persist pending expiries, including active rules created before IOC grading existed."""
        conn.execute(
            "INSERT OR IGNORE INTO agent_state(name,value) "
            "SELECT 'ioc_expiry:' || id, expires_at FROM finding_suppressions WHERE expires_at > ?",
            (at.isoformat(),),
        )

    def _refresh_rule_iocs(self, conn: sqlite3.Connection, rule: sqlite3.Row) -> None:
        sql = "SELECT id, findings_json FROM analyses WHERE findings_json IS NOT NULL"
        params = ()
        if rule["scope"] == "finding":
            sql += " AND id=?"
            params = (rule["analysis_id"],)
        for aid, blob in conn.execute(sql, params):
            findings = [Finding.from_dict(item) for item in decode_blob("findings", blob)]
            matched = [finding for finding in findings if _matches(rule, aid, finding)]
            if not matched:
                continue
            findings = self._apply_finding_suppressions(conn, aid, findings)
            iocs = [self._row_to_ioc(row) for row in conn.execute("SELECT * FROM iocs WHERE analysis_id=?", (aid,))]
            changed = apply_finding_severities(iocs, findings, changed_findings=matched)
            conn.executemany("UPDATE iocs SET severity=? WHERE id=?", [(ioc.severity.value, ioc.id) for ioc in changed])

    def _refresh_expired_iocs(self, conn: sqlite3.Connection) -> None:
        """Apply due rule expiries before serving database readers, including after a restart."""
        due = "SELECT name FROM agent_state WHERE name GLOB 'ioc_expiry:*' AND value <= ?"
        now = (datetime.now(UTC).isoformat(),)
        if conn.execute(due + " LIMIT 1", now).fetchone() is None:
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            for (name,) in conn.execute(due, now).fetchall():
                rule = conn.execute("SELECT * FROM finding_suppressions WHERE id=?", (name.split(":")[1],)).fetchone()
                if rule is not None:
                    self._refresh_rule_iocs(conn, rule)
                conn.execute("DELETE FROM agent_state WHERE name=?", (name,))
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
