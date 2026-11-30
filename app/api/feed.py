"""IOC feed aggregation queries."""

from __future__ import annotations

import base64
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

from app.database.repository import CaseRepository

# SQL expression that maps the worst severity across grouped rows to a numeric score.
# MAX ensures duplicates of the same indicator always surface the highest score.
_SCORE_CASE = (
    "MAX(CASE LOWER(COALESCE(i.severity, 'medium')) "
    "WHEN 'low' THEN 25 WHEN 'medium' THEN 50 WHEN 'high' THEN 75 "
    "WHEN 'critical' THEN 100 ELSE 50 END)"
)

# Reverse mapping: score → severity label used in the response payload.
_SCORE_SEV = {25: "low", 50: "medium", 75: "high", 100: "critical"}


def parse_feed_timestamp(value: Any, *, naive_is_local: bool = True) -> datetime | None:
    """Parse an ISO 8601 string into an offset-aware UTC datetime.

    Args:
        value: ISO 8601 text (offset, ``Z`` or naive).
        naive_is_local: How to read a value with no offset. Stored
            ``analyzed_at`` rows from before v3.1 were written with naive
            ``datetime.now()`` and are server-local time, and the documented
            ``since`` format (``2026-06-01T00:00:00``) was compared against
            those rows, so both default to local. Pass False to read a
            naive value as UTC.

    Returns:
        The instant in UTC, or ``None`` when ``value`` is empty or unparseable.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
        if parsed.tzinfo is None:
            parsed = parsed.astimezone() if naive_is_local else parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _stored_epoch(value: Any) -> float | None:
    """SQL helper: stored ``analyzed_at`` text -> epoch seconds (NULL if unreadable)."""
    parsed = parse_feed_timestamp(value)
    return parsed.timestamp() if parsed is not None else None


@dataclass
class IOCFilter:
    """Filters for the IOC feed."""

    since: str | None = None  # ISO 8601
    min_score: int = 0
    types: list[str] = field(default_factory=list)
    tag: str | None = None
    case_id: str | None = None
    limit: int = 1000
    offset: int = 0


def _register_sql_helpers(conn: sqlite3.Connection) -> None:
    conn.create_function("ph_stored_epoch", 1, _stored_epoch, deterministic=True)


class InvalidFeedCursor(ValueError):
    """The cursor cannot be used with this feed query."""


def _cursor_binding(filt: IOCFilter) -> list[bytes]:
    filters = [filt.since, filt.min_score, sorted(set(filt.types)), filt.tag, filt.case_id]
    return [b"pcap-hunter-ioc-feed-v1", json.dumps(filters, separators=(",", ":")).encode()]


def _decode_cursor(codec: AESSIV, cursor: str, filt: IOCFilter) -> tuple[int, str, int]:
    try:
        if len(cursor) > 256 or not cursor.startswith("v1."):
            raise ValueError
        encrypted = base64.b64decode(cursor[3:], altchars=b"-_", validate=True)
        if base64.urlsafe_b64encode(encrypted).decode() != cursor[3:]:
            raise ValueError
        data = json.loads(codec.decrypt(encrypted, _cursor_binding(filt)))
        if (
            not isinstance(data, list)
            or len(data) != 3
            or type(data[0]) is not int
            or not 0 <= data[0] <= 2**63 - 1
            or not isinstance(data[1], str)
            or type(data[2]) is not int
            or not 0 < data[2] <= data[0]
        ):
            raise ValueError
        return tuple(data)
    except (InvalidTag, ValueError, TypeError):
        raise InvalidFeedCursor("Invalid IOC feed cursor") from None


def query_iocs(repo: CaseRepository, filt: IOCFilter) -> list[dict[str, Any]]:
    """Aggregate IOC entries for callers that only need the rows."""
    return query_ioc_page(repo, filt)[0]


def query_ioc_page(
    repo: CaseRepository, filt: IOCFilter, *, cursor: str | None = None
) -> tuple[list[dict[str, Any]], str | None]:
    """Return an IOC page and an opaque cursor bound to its filters.

    An IOC id watermark freezes membership against later inserts, including
    backdated analyses and new observations of existing indicators. Updates
    and deletes to existing data do not have historical versions.
    """
    where: list[str] = []
    params: list[Any] = []

    if filt.types:
        placeholders = ",".join("?" * len(filt.types))
        where.append(f"i.ioc_type IN ({placeholders})")
        params.extend(filt.types)
    if filt.since:
        # Stored timestamps mix naive-local (legacy) and explicit-offset text, so
        # a string comparison is wrong; compare instants instead.
        since = parse_feed_timestamp(filt.since)
        if since is None:
            raise ValueError("since must be an ISO 8601 datetime")
        where.append("ph_stored_epoch(a.analyzed_at) >= ?")
        params.append(since.timestamp())
    if filt.case_id:
        where.append("a.case_id = ?")
        params.append(filt.case_id)
    if filt.tag:
        where.append(
            "a.case_id IN (SELECT ct2.case_id FROM case_tags ct2 JOIN tags t2 ON t2.id = ct2.tag_id WHERE t2.name = ?)"
        )
        params.append(filt.tag)

    conn = repo._get_conn()
    try:
        conn.execute("BEGIN")
        _register_sql_helpers(conn)
        key = conn.execute("SELECT value FROM agent_state WHERE name='cursor_key'").fetchone()[0]
        codec = AESSIV(bytes.fromhex(key))
        if cursor is None:
            watermark = conn.execute("SELECT COALESCE(MAX(id), 0) FROM iocs").fetchone()[0]
            seek = ""
            seek_params = []
        else:
            watermark, last_seen, anchor_id = _decode_cursor(codec, cursor, filt)
            anchor = conn.execute("SELECT value, ioc_type FROM iocs WHERE id = ?", (anchor_id,)).fetchone()
            if anchor is None:
                raise InvalidFeedCursor("IOC feed cursor anchor no longer exists")
            seek = """(COALESCE(MAX(a.analyzed_at), '') < ?
                    OR (COALESCE(MAX(a.analyzed_at), '') = ? AND (i.value,i.ioc_type) > (?,?)))"""
            seek_params = [last_seen, last_seen, anchor["value"], anchor["ioc_type"]]
        where.append("i.id <= ?")
        params.append(watermark)
        conditions = " AND ".join(where)
        having = ([f"{_SCORE_CASE} >= ?"] if filt.min_score else []) + ([seek] if seek else [])
        having_sql = " HAVING " + " AND ".join(having) if having else ""
        key_params = ([filt.min_score] if filt.min_score else []) + seek_params
        paging_sql = "LIMIT ? OFFSET ?" if filt.offset else "LIMIT ?"
        paging_params = [filt.limit + 1, filt.offset] if filt.offset else [filt.limit + 1]
        # Find the page using only the sort and score keys. Tag and analysis
        # joins/aggregates then scale with the page, even for deep cursors.
        sql = f"""
            WITH page AS MATERIALIZED (
                SELECT i.ioc_type, i.value, COALESCE(MAX(a.analyzed_at), '') AS sort_time, MIN(i.id) AS anchor_id
                FROM iocs i JOIN analyses a ON a.id = i.analysis_id
                WHERE {conditions}
                GROUP BY i.ioc_type, i.value
                {having_sql}
                ORDER BY sort_time DESC, i.value, i.ioc_type
                {paging_sql}
            )
            SELECT page.ioc_type, page.value, page.sort_time, page.anchor_id, {_SCORE_CASE} AS score,
                   MIN(a.analyzed_at) AS first_seen, MAX(a.analyzed_at) AS last_seen,
                   GROUP_CONCAT(DISTINCT a.case_id) AS case_ids,
                   GROUP_CONCAT(DISTINCT i.analysis_id) AS analysis_ids,
                   GROUP_CONCAT(DISTINCT t.name) AS tag_names
            FROM page
            JOIN iocs i ON i.ioc_type = page.ioc_type AND i.value = page.value
            JOIN analyses a ON i.analysis_id = a.id
            LEFT JOIN case_tags ct ON ct.case_id = a.case_id
            LEFT JOIN tags t ON t.id = ct.tag_id
            WHERE {conditions}
            GROUP BY page.ioc_type, page.value, page.sort_time, page.anchor_id
            ORDER BY page.sort_time DESC, page.value, page.ioc_type
        """
        rows = conn.execute(sql, [*params, *key_params, *paging_params, *params]).fetchall()
        next_cursor = None
        if len(rows) > filt.limit:
            rows = rows[: filt.limit]
            last = rows[-1]
            payload = json.dumps([watermark, last["sort_time"], last["anchor_id"]], separators=(",", ":")).encode()
            encrypted = codec.encrypt(payload, _cursor_binding(filt))
            next_cursor = "v1." + base64.urlsafe_b64encode(encrypted).decode()
        analysis_ids = {
            analysis_id for row in rows for analysis_id in (row["analysis_ids"] or "").split(",") if analysis_id
        }
        mapping_by_analysis: dict[str, dict] = {}
        if analysis_ids:
            placeholders = ",".join("?" * len(analysis_ids))
            mapping_rows = conn.execute(
                f"SELECT id, attack_mapping_json FROM analyses WHERE id IN ({placeholders})",
                tuple(analysis_ids),
            ).fetchall()
            for mapping_row in mapping_rows:
                mapping = repo._decompress_json(mapping_row["attack_mapping_json"])
                if isinstance(mapping, dict):
                    mapping_by_analysis[mapping_row["id"]] = mapping
    finally:
        conn.close()

    out: list[dict[str, Any]] = []
    for row in rows:
        d = dict(row)
        score = int(d["score"] or 50)
        techniques = sorted(
            {
                str(technique.get("technique_id"))
                for analysis_id in (d.get("analysis_ids") or "").split(",")
                for technique in (mapping_by_analysis.get(analysis_id, {}).get("techniques") or [])
                if isinstance(technique, dict) and technique.get("technique_id")
            }
        )
        out.append(
            {
                "type": d["ioc_type"],
                "value": d["value"],
                "severity": _SCORE_SEV.get(score, "medium"),
                "score": score,
                "tags": [t for t in (d.get("tag_names") or "").split(",") if t],
                "first_seen": d["first_seen"],
                "last_seen": d["last_seen"],
                "case_ids": [c for c in (d.get("case_ids") or "").split(",") if c],
                "mitre_techniques": techniques,
            }
        )
    return out, next_cursor
