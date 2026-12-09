"""Auditable, expiring suppression rules applied at finding read time."""

from __future__ import annotations

import logging
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime
from itertools import groupby
from operator import itemgetter

from app.contracts.blobs import decode_blob
from app.contracts.findings import Finding
from app.database.ioc_severity import SuppressionRule, apply_finding_severities, entity_key, finding_keys

logger = logging.getLogger(__name__)


def _matches(rule, analysis_id: str, finding: Finding) -> bool:
    if rule["scope"] == "finding":
        return rule["analysis_id"] == analysis_id and rule["finding_id"] == finding.id
    if rule["scope"] == "detector_entity" and rule["detector"] != finding.detector:
        return False
    group, target = rule["entity_type"], rule["entity_value"]
    values = finding.entities.get(group, [])
    if target in values:
        return True
    if not values or (group == "ips" and ":" not in target):
        return False
    key = entity_key(group, target)
    return key is not None and any(isinstance(value, str) and entity_key(group, value) == key for value in values)


def _commit_ioc_refresh(conn, operation):
    """Plan optimistically, then reserve the writer if successive WAL snapshots go stale."""
    for _ in range(2):
        try:
            with conn:
                conn.execute("BEGIN")
                return operation()
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorcode", 0) & 0xFF != sqlite3.SQLITE_BUSY:
                raise

    with conn:
        conn.execute("BEGIN IMMEDIATE")
        return operation()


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
        rule = {
            "scope": scope,
            "analysis_id": analysis_id if scope == "finding" else None,
            "finding_id": finding_id if scope == "finding" else None,
            "detector": finding.detector if scope == "detector_entity" else None,
            "entity_type": entity_type if scope != "finding" else None,
            "entity_value": entity_value if scope != "finding" else None,
            "reason": reason,
            "actor": actor,
            "created_at": now,
            "expires_at": expires_at.isoformat() if expires_at else None,
        }

        def publish():
            updates = self._plan_rule_ioc_updates(conn, rule, adding=True)
            cursor = conn.execute(
                "INSERT INTO finding_suppressions "
                "(scope,analysis_id,finding_id,detector,entity_type,entity_value,reason,actor,created_at,expires_at) "
                "VALUES (:scope,:analysis_id,:finding_id,:detector,:entity_type,:entity_value,:reason,:actor,"
                ":created_at,:expires_at)",
                rule,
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
            conn.executemany("UPDATE iocs SET severity=? WHERE id=?", updates)
            if rule["expires_at"]:
                conn.execute(
                    "INSERT INTO agent_state(name,value) VALUES (?,?)",
                    (f"ioc_expiry:{suppression_id}", rule["expires_at"]),
                )
            return {
                "id": suppression_id,
                "scope": scope,
                "actor": actor,
                "reason": reason,
                "created_at": now,
                "expires_at": expires_at.isoformat() if expires_at else None,
            }

        with closing(self._get_conn()) as conn:
            return _commit_ioc_refresh(conn, publish)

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

    @staticmethod
    def _finding_rules(
        conn: sqlite3.Connection, analysis_id: str, findings: list[Finding], *, at: datetime | None = None
    ) -> dict[str, list[SuppressionRule]]:
        if not findings:
            return {}
        now = (at or datetime.now(UTC)).astimezone(UTC).isoformat()
        rows = conn.execute(
            "SELECT * FROM finding_suppressions WHERE (analysis_id IS NULL OR analysis_id=?) "
            "AND (expires_at IS NULL OR expires_at > ?) ORDER BY id DESC",
            (analysis_id, now),
        ).fetchall()
        return {f.id: [rule for rule in rows if _matches(rule, analysis_id, f)] for f in findings}

    @staticmethod
    def _apply_finding_suppressions(findings: list[Finding], rules: dict[str, list[SuppressionRule]]) -> list[Finding]:
        """Overlay the newest matching reason without changing persisted detector verdicts."""
        return [
            replace(
                f, suppressed=bool(rules[f.id]), suppression_reason=rules[f.id][0]["reason"] if rules[f.id] else None
            )
            for f in findings
        ]

    @staticmethod
    def _schedule_ioc_expiries(conn: sqlite3.Connection, at: datetime) -> None:
        """Persist pending expiries, including active rules created before IOC grading existed."""
        conn.execute(
            "INSERT OR IGNORE INTO agent_state(name,value) "
            "SELECT 'ioc_expiry:' || id, expires_at FROM finding_suppressions WHERE expires_at > ?",
            (at.isoformat(),),
        )

    def _plan_rule_ioc_updates(self, conn: sqlite3.Connection, rule: SuppressionRule, *, adding: bool = False):
        updates = []
        if rule["scope"] == "finding":
            rows = conn.execute("SELECT * FROM iocs WHERE analysis_id=?", (rule["analysis_id"],))
        else:
            key = entity_key(rule["entity_type"], rule["entity_value"])
            if key is None:
                return updates
            # Both arms are equality lookups. Aliases exist only for noncanonical spellings.
            rows = conn.execute(
                "SELECT * FROM iocs WHERE ioc_type=? AND value=? UNION ALL "
                "SELECT * FROM iocs WHERE ioc_type=? AND lookup_alias=? ORDER BY analysis_id",
                (*key, *key),
            )
        for aid, group in groupby(rows, key=itemgetter("analysis_id")):
            row = conn.execute("SELECT findings_json FROM analyses WHERE id=?", (aid,)).fetchone()
            if row is None or row[0] is None:
                continue
            try:
                findings = [Finding.from_dict(item) for item in decode_blob("findings", row[0])]
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
                logger.warning(
                    "Skipping IOC refresh for analysis %s: unreadable findings (%s)", aid, type(exc).__name__
                )
                continue
            matched = [finding for finding in findings if _matches(rule, aid, finding)]
            if not matched:
                continue
            affected = {key for f in matched for key in finding_keys(f)} if rule["scope"] == "finding" else None
            iocs = [self._row_to_ioc(row) for row in group]
            active = self._finding_rules(conn, aid, findings)
            if adding:
                for finding in matched:
                    active[finding.id].append(rule)
            changed = apply_finding_severities(iocs, findings, active, affected=affected)
            updates.extend((ioc.severity.value, ioc.id) for ioc in changed)
        return updates

    def _refresh_expired_iocs(self, conn: sqlite3.Connection) -> None:
        """Apply due rule expiries before serving database readers, including after a restart."""
        due = "SELECT name FROM agent_state WHERE name GLOB 'ioc_expiry:*' AND value <= ?"
        now = (datetime.now(UTC).isoformat(),)
        if conn.execute(due + " LIMIT 1", now).fetchone() is None:
            return

        # Claim the refresh before planning. Other readers can serve the last committed grades.
        timeout_ms = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        try:
            conn.execute("PRAGMA busy_timeout=0")
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                names = conn.execute(due, now).fetchall()
                updates = []
                for (name,) in names:
                    rule = conn.execute(
                        "SELECT * FROM finding_suppressions WHERE id=?", (name.split(":")[1],)
                    ).fetchone()
                    if rule is not None:
                        updates.extend(self._plan_rule_ioc_updates(conn, rule))
                conn.executemany("UPDATE iocs SET severity=? WHERE id=?", updates)
                conn.executemany("DELETE FROM agent_state WHERE name=?", names)
        finally:
            conn.execute(f"PRAGMA busy_timeout={timeout_ms}")
