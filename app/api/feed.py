"""IOC feed aggregation queries."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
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
            parsed = parsed.astimezone() if naive_is_local else parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError, OSError):
        return None


def _stored_epoch(value: Any) -> float | None:
    """SQL helper: stored ``analyzed_at`` text -> epoch seconds (NULL if unreadable)."""
    parsed = parse_feed_timestamp(value)
    return parsed.timestamp() if parsed is not None else None


def _epoch_micros(parsed: datetime) -> int:
    """UTC microseconds since the Unix epoch, without float rounding."""
    delta = parsed.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    return delta.days * 86_400_000_000 + delta.seconds * 1_000_000 + delta.microseconds


def _stored_micros(value: Any) -> int | None:
    """SQL helper: stored ``analyzed_at`` text -> integer microseconds, or NULL."""
    parsed = parse_feed_timestamp(value)
    return _epoch_micros(parsed) if parsed is not None else None


# Bias signed microseconds into a zero-padded key whose text order matches time order.
_RANK_BIAS = 1 << 63
# Unparseable sightings sort after every real instant on ``ORDER BY sort_micros DESC``.
_SORT_MICROS = "COALESCE(MAX(ph_stored_micros(a.analyzed_at)), -9223372036854775808)"


def _stored_rank_key(value: Any) -> str | None:
    """SQL helper: ``<20-digit instant>|<original text>`` so MIN/MAX keep the stored string."""
    micros = _stored_micros(value)
    if micros is None or not isinstance(value, str):
        return None
    biased = micros + _RANK_BIAS
    if biased < 0 or biased >= 10**20:
        return None
    return f"{biased:020d}|{value}"


def _sighting_text(ranked: str | None) -> str | None:
    """Drop the instant prefix and return the stored timestamp text."""
    if not ranked:
        return None
    _prefix, separator, original = ranked.partition("|")
    return original if separator else ranked


def _decode_names(value: Any) -> list[str]:
    """Decode a JSON array of tag names. NULL and non-arrays become an empty list."""
    if not value:
        return []
    try:
        parsed = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return []
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, str) and item]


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
    conn.create_function("ph_stored_micros", 1, _stored_micros, deterministic=True)
    conn.create_function("ph_rank_key", 1, _stored_rank_key, deterministic=True)


class InvalidFeedCursor(ValueError):
    """The cursor cannot be used with this feed query."""


def _cursor_binding(filt: IOCFilter) -> list[bytes]:
    filters = [filt.since, filt.min_score, sorted(set(filt.types)), filt.tag, filt.case_id]
    return [b"pcap-hunter-ioc-feed-v2", json.dumps(filters, separators=(",", ":")).encode()]


def _decode_cursor(codec: AESSIV, cursor: str, filt: IOCFilter) -> tuple[int, int, int]:
    try:
        if len(cursor) > 256 or not cursor.startswith("v2."):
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
            or type(data[1]) is not int
            or not -(2**63) <= data[1] <= 2**63 - 1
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
            watermark, last_micros, anchor_id = _decode_cursor(codec, cursor, filt)
            anchor = conn.execute("SELECT value, ioc_type FROM iocs WHERE id = ?", (anchor_id,)).fetchone()
            if anchor is None:
                raise InvalidFeedCursor("IOC feed cursor anchor no longer exists")
            seek = f"""({_SORT_MICROS} < ?
                    OR ({_SORT_MICROS} = ? AND (i.value,i.ioc_type) > (?,?)))"""
            seek_params = [last_micros, last_micros, anchor["value"], anchor["ioc_type"]]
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
                SELECT i.ioc_type, i.value, {_SORT_MICROS} AS sort_micros, MIN(i.id) AS anchor_id
                FROM iocs i JOIN analyses a ON a.id = i.analysis_id
                WHERE {conditions}
                GROUP BY i.ioc_type, i.value
                {having_sql}
                ORDER BY sort_micros DESC, i.value, i.ioc_type
                {paging_sql}
            )
            SELECT page.ioc_type, page.value, page.sort_micros, page.anchor_id, {_SCORE_CASE} AS score,
                   MIN(ph_rank_key(a.analyzed_at)) AS first_seen, MAX(ph_rank_key(a.analyzed_at)) AS last_seen,
                   GROUP_CONCAT(DISTINCT a.case_id) AS case_ids,
                   GROUP_CONCAT(DISTINCT i.analysis_id) AS analysis_ids,
                   json_group_array(DISTINCT t.name) FILTER (WHERE t.name IS NOT NULL) AS tag_names
            FROM page
            JOIN iocs i ON i.ioc_type = page.ioc_type AND i.value = page.value
            JOIN analyses a ON i.analysis_id = a.id
            LEFT JOIN case_tags ct ON ct.case_id = a.case_id
            LEFT JOIN tags t ON t.id = ct.tag_id
            WHERE {conditions}
            GROUP BY page.ioc_type, page.value, page.sort_micros, page.anchor_id
            ORDER BY page.sort_micros DESC, page.value, page.ioc_type
        """
        rows = conn.execute(sql, [*params, *key_params, *paging_params, *params]).fetchall()
        next_cursor = None
        if len(rows) > filt.limit:
            rows = rows[: filt.limit]
            last = rows[-1]
            payload = json.dumps(
                [watermark, int(last["sort_micros"]), int(last["anchor_id"])], separators=(",", ":")
            ).encode()
            encrypted = codec.encrypt(payload, _cursor_binding(filt))
            next_cursor = "v2." + base64.urlsafe_b64encode(encrypted).decode()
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
                "tags": _decode_names(d.get("tag_names")),
                "first_seen": _sighting_text(d["first_seen"]),
                "last_seen": _sighting_text(d["last_seen"]),
                "case_ids": [c for c in (d.get("case_ids") or "").split(",") if c],
                "mitre_techniques": techniques,
            }
        )
    return out, next_cursor


_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_StixVersionKey = tuple[str, str]
# Ledger row: content digest, ``modified`` and ``created`` in UTC milliseconds (``created`` is NULL on older rows).
_StixVersion = tuple[str, int, int | None]


def stix_millis(stamp: str) -> int:
    """STIX timestamp text (``...Z``) -> integer UTC milliseconds since the Unix epoch."""
    return _epoch_micros(datetime.fromisoformat(stamp)) // 1000


def stix_stamp(millis: int) -> str:
    """Integer UTC milliseconds since the Unix epoch -> STIX timestamp text."""
    instant = _UNIX_EPOCH + timedelta(milliseconds=millis)
    return instant.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def publish_stix_versions(
    repo: CaseRepository, indicators: list[tuple[str, dict[str, Any]]], *, now: datetime | None = None
) -> None:
    """Give each STIX indicator a durable version.

    STIX consumers keep one version per ``id`` and replace it only with a later
    ``modified``. On entry each indicator's ``modified`` is its sighting time.
    Content (every property but ``modified``) equal to the last version
    published for that indicator keeps that version, or the sighting time if
    that is later. New or changed content gets ``max(now, sighting + 1 ms,
    last published + 1 ms)``, which is later than anything published for the
    indicator before, including releases without this ledger. Those used the
    sighting time.

    ``created`` is the ``created`` of the first publication the ledger holds,
    because STIX 2.1 keeps it across versions. An earlier first sighting moves
    ``valid_from`` and is a new version.

    Args:
        repo: Case repository holding ``ioc_stix_versions``.
        indicators: ``(ioc_type, indicator)`` pairs. ``indicator["created"]`` and ``indicator["modified"]``
            are replaced.
        now: Publication time. Defaults to the current time.
    """
    if not indicators:
        return
    now_ms = _epoch_micros(now or datetime.now(UTC)) // 1000
    entries = [
        (
            (str(indicator["id"]), ioc_type),
            indicator,
            stix_millis(indicator["modified"]),
            stix_millis(indicator["created"]),
        )
        for ioc_type, indicator in indicators
    ]
    ids = sorted({key[0] for key, _indicator, _sighted, _created in entries})
    conn = repo._get_conn()
    try:
        versions, writes = _plan_stix_versions(entries, _stored_stix_versions(conn, ids), now_ms)
        if writes:
            # Plan again under the write lock, so concurrent polls publish one version.
            conn.execute("BEGIN IMMEDIATE")
            versions, writes = _plan_stix_versions(entries, _stored_stix_versions(conn, ids), now_ms)
            conn.executemany(
                "INSERT INTO ioc_stix_versions (indicator_id, ioc_type, content_sha256, modified_ms, created_ms) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(indicator_id, ioc_type) DO UPDATE SET "
                "content_sha256 = excluded.content_sha256, modified_ms = excluded.modified_ms, "
                "created_ms = COALESCE(ioc_stix_versions.created_ms, excluded.created_ms)",
                [(*key, digest, modified, created) for key, (digest, modified, created) in writes.items()],
            )
            conn.commit()
    finally:
        conn.close()
    for (_ioc_type, indicator), (created, modified) in zip(indicators, versions, strict=True):
        indicator["created"] = stix_stamp(created)
        indicator["modified"] = stix_stamp(modified)


def _stored_stix_versions(conn: sqlite3.Connection, ids: list[str]) -> dict[_StixVersionKey, _StixVersion]:
    placeholders = ",".join("?" * len(ids))
    rows = conn.execute(
        "SELECT indicator_id, ioc_type, content_sha256, modified_ms, created_ms FROM ioc_stix_versions "
        f"WHERE indicator_id IN ({placeholders})",
        ids,
    ).fetchall()
    return {(row[0], row[1]): (row[2], int(row[3]), None if row[4] is None else int(row[4])) for row in rows}


def _stix_content_digest(indicator: dict[str, Any], created_ms: int) -> str:
    """SHA-256 of every indicator property except ``modified``, with the published ``created``."""
    content = {key: value for key, value in indicator.items() if key != "modified"}
    content["created"] = stix_stamp(created_ms)
    return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _plan_stix_versions(
    entries: list[tuple[_StixVersionKey, dict[str, Any], int, int]],
    stored: dict[_StixVersionKey, _StixVersion],
    now_ms: int,
) -> tuple[list[tuple[int, int]], dict[_StixVersionKey, _StixVersion]]:
    """Return each entry's ``(created, modified)`` in milliseconds and the ledger rows that change."""
    versions: list[tuple[int, int]] = []
    writes: dict[_StixVersionKey, _StixVersion] = {}
    for key, indicator, sighted, first_created in entries:
        previous = stored.get(key)
        # A row from before ``created_ms`` pins the current sighting-derived ``created`` on its next poll.
        created = previous[2] if previous is not None and previous[2] is not None else first_created
        digest = _stix_content_digest(indicator, created)
        if previous is not None and previous[0] == digest:
            modified = max(previous[1], sighted)
        else:
            modified = max(now_ms, sighted + 1, previous[1] + 1 if previous is not None else sighted + 1)
        row = (digest, modified, created)
        if previous != row:
            stored[key] = writes[key] = row
        versions.append((created, modified))
    return versions, writes
