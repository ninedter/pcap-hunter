"""GET /api/v1/iocs.{json,csv,stix} — egress feed for SIEM/log analysis platforms."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from datetime import UTC, datetime
from email.utils import format_datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from app.api.deps import get_repo, require_feed_scope
from app.api.feed import (
    InvalidFeedCursor,
    IOCFilter,
    parse_feed_timestamp,
    publish_stix_versions,
    query_ioc_page,
)
from app.utils.export import _sanitize_csv_value
from app.utils.stix_export import MALICIOUS_SEVERITIES, determine_hash_type, feed_indicator_id, ip_observable_type

router = APIRouter(prefix="/api/v1", tags=["egress"])


def _build_filter(
    since: str | None,
    min_score: int,
    types: str | None,
    tag: str | None,
    case_id: str | None,
    limit: int,
    cursor: str | None,
) -> tuple[IOCFilter, str | None]:
    """Validate filters and accept numeric cursors from legacy feed clients."""
    type_list = [t.strip() for t in (types or "").split(",") if t.strip()]
    offset = 0
    if cursor and cursor.isascii() and cursor.isdigit():
        if len(cursor) > 12:
            raise _invalid_cursor()
        offset = int(cursor)
        cursor = None
    if since is not None and parse_feed_timestamp(since) is None:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_since",
                "title": "Unprocessable Entity",
                "detail": "since must be an ISO 8601 datetime, for example 2026-08-01T00:00:00Z.",
            },
        )
    filt = IOCFilter(
        since=since,
        min_score=min_score,
        types=type_list,
        tag=tag,
        case_id=case_id,
        limit=min(limit, 10000),
        offset=offset,
    )
    return filt, cursor or None


def _invalid_cursor() -> HTTPException:
    return HTTPException(
        status_code=422,
        detail={
            "code": "invalid_cursor",
            "title": "Unprocessable Entity",
            "detail": "cursor must be the next_cursor value returned by a previous page.",
        },
    )


def _feed_page(repo, since, min_score, types, tag, case_id, limit, cursor):
    filt, seek_cursor = _build_filter(since, min_score, types, tag, case_id, limit, cursor)
    try:
        return query_ioc_page(repo, filt, cursor=seek_cursor)
    except InvalidFeedCursor:
        raise _invalid_cursor() from None


def _etag_for(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _last_modified(rows: list[dict]) -> str | None:
    """Stored text of the newest sighting instant on the page.

    Text order of ISO timestamps is not time order once offsets differ.
    """
    best_text = None
    best_instant = None
    for row in rows:
        text = row.get("last_seen")
        if not isinstance(text, str) or not text:
            continue
        instant = parse_feed_timestamp(text)
        if instant is None:
            continue
        if best_instant is None or instant > best_instant:
            best_instant = instant
            best_text = text
    return best_text


def _http_date(iso_ts: str | None) -> str | None:
    """ISO-8601 (DB format) -> RFC 7231 IMF-fixdate; None if unparseable."""
    if not iso_ts:
        return None
    try:
        dt = datetime.fromisoformat(iso_ts)
    except ValueError:
        return None
    if dt.tzinfo is None:
        # Rows are written by naive-local datetime.now() — interpret as local time.
        dt = dt.astimezone()
    return format_datetime(dt.astimezone(UTC), usegmt=True)


# One If-None-Match list member: an entity-tag, weak or strong, or a bare token as
# older clients of this API sent it. Quoted tags may contain commas.
_ENTITY_TAG = re.compile(r'(?:W/)?"([^"]*)"|([^\s,]+)')


def _if_none_match(values: list[str], etag: str) -> bool:
    """Whether ``If-None-Match`` names the current representation (RFC 9110 section 13.1.2).

    Args:
        values: Every ``If-None-Match`` field line. Repeated lines form one list.
        etag: Opaque tag of the response that would be sent.

    Returns:
        True for ``*``, or when any listed tag equals ``etag`` under weak comparison
        (``W/`` is ignored on both sides). A GET then gets ``304 Not Modified``.
    """
    header = ",".join(values).strip()
    if header == "*":
        return True
    for match in _ENTITY_TAG.finditer(header):
        quoted, bare = match.groups()
        tag = quoted if quoted is not None else bare.removeprefix("W/").strip('"')
        if tag == etag:
            return True
    return False


def _conditional_response(request: Request, body: bytes, media_type: str, last_modified: str | None) -> Response:
    etag = _etag_for(body)
    headers = {"ETag": f'W/"{etag}"', "Cache-Control": "private, max-age=60"}
    if _if_none_match(request.headers.getlist("If-None-Match"), etag):
        return Response(status_code=304, headers=headers | {"Vary": "Accept-Encoding"})
    http_date = _http_date(last_modified)
    if http_date:
        headers["Last-Modified"] = http_date
    return Response(content=body, media_type=media_type, headers=headers)


# ── JSON feed ───────────────────────────────────────────────────────────────


@router.get("/iocs.json")
def iocs_json(
    request: Request,
    since: str | None = Query(default=None),
    min_score: int = Query(default=0, ge=0, le=100),
    type: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    case_id: str | None = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=10000),
    cursor: str | None = Query(default=None),
    _scope=Depends(require_feed_scope),
    repo=Depends(get_repo),
):
    """Page with the opaque `next_cursor` from the previous response.

    Numeric cursor values remain supported as deprecated row offsets.
    """
    rows, next_cursor = _feed_page(repo, since, min_score, type, tag, case_id, limit, cursor)
    payload = {"iocs": rows, "count": len(rows), "next_cursor": next_cursor}
    body = json.dumps(payload).encode("utf-8")
    return _conditional_response(request, body, "application/json", _last_modified(rows))


# ── CSV feed ────────────────────────────────────────────────────────────────

CSV_HEADER = [
    "type",
    "value",
    "score",
    "severity",
    "tags",
    "first_seen",
    "last_seen",
    "case_ids",
    "mitre_techniques",
]


def _csv_safe(value: str) -> str:
    """Prefix values that would be interpreted as a formula by Excel/Sheets."""
    return _sanitize_csv_value(value)


@router.get("/iocs.csv")
def iocs_csv(
    request: Request,
    since: str | None = Query(default=None),
    min_score: int = Query(default=0, ge=0, le=100),
    type: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    case_id: str | None = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=10000),
    cursor: str | None = Query(default=None),
    _scope=Depends(require_feed_scope),
    repo=Depends(get_repo),
):
    rows, _ = _feed_page(repo, since, min_score, type, tag, case_id, limit, cursor)

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CSV_HEADER)
    for r in rows:
        writer.writerow(
            [
                _csv_safe(r["type"]),
                _csv_safe(r["value"]),
                r["score"],
                r["severity"],
                _csv_safe(";".join(r["tags"])),
                r["first_seen"] or "",
                r["last_seen"] or "",
                _csv_safe(";".join(r["case_ids"])),
                _csv_safe(";".join(r["mitre_techniques"])),
            ]
        )
    body = out.getvalue().encode("utf-8")
    return _conditional_response(request, body, "text/csv", _last_modified(rows))


# ── STIX 2.1 feed ──────────────────────────────────────────────────────────


@router.get("/iocs.stix", operation_id="iocs_stix_dot")
@router.get("/iocs/stix", operation_id="iocs_stix_path")
def iocs_stix(
    request: Request,
    since: str | None = Query(default=None),
    min_score: int = Query(default=0, ge=0, le=100),
    type: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    case_id: str | None = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=10000),
    cursor: str | None = Query(default=None),
    _scope=Depends(require_feed_scope),
    repo=Depends(get_repo),
):
    """STIX 2.1 indicator bundle of the IOC feed.

    Timestamps are STIX UTC (``...Z``). Pass the opaque cursor from the JSON
    feed with the same filters. Numeric cursor values remain supported as
    deprecated row offsets. STIX bundles do not include a cursor.
    """
    rows, _ = _feed_page(repo, since, min_score, type, tag, case_id, limit, cursor)

    indicators = _stix_indicators(rows)
    # Consumers keep one version per id and take only a later ``modified``.
    publish_stix_versions(repo, indicators)
    bundle = _stix_bundle([indicator for _ioc_type, indicator in indicators])
    body = json.dumps(bundle).encode("utf-8")
    return _conditional_response(request, body, "application/json", _last_modified(rows))


def _stix_label(severity: str) -> str:
    """Map a feed severity to a STIX label. Only high and critical are malicious."""
    if severity in MALICIOUS_SEVERITIES:
        return "malicious-activity"
    if severity == "low":
        return "benign"
    return "anomalous-activity"


def _stix_provenance(row: dict) -> str:
    """Record the severity and score that justified the indicator label."""
    severity = str(row.get("severity") or "").strip().lower()
    text = f"PCAP Hunter severity {severity or 'unspecified'}"
    score = row.get("score")
    if type(score) is int:
        text += f", score {score}"
    return text + "."


def _to_stix_bundle(rows: list[dict]) -> dict:
    """Build a minimal STIX 2.1 bundle of indicator objects, versioned by sighting time."""
    return _stix_bundle([indicator for _ioc_type, indicator in _stix_indicators(rows)])


def _stix_indicators(rows: list[dict]) -> list[tuple[str, dict]]:
    """``(ioc_type, indicator)`` for each row with a STIX pattern. ``modified`` is the sighting time."""
    objects = []
    for r in rows:
        pattern = _row_to_stix_pattern(r)
        if not pattern:
            continue
        created = _stix_timestamp(r["first_seen"])
        # Same fixed-width UTC format on both sides, so text order is time order.
        modified = max(created, _stix_timestamp(r["last_seen"] or r["first_seen"]))
        severity = str(r.get("severity") or "").strip().lower()
        objects.append(
            (
                r["type"],
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": feed_indicator_id(r["value"]),
                    "created": created,
                    "modified": modified,
                    "pattern_type": "stix",
                    "pattern": pattern,
                    "valid_from": created,
                    "labels": [_stix_label(severity)],
                    "description": _stix_provenance(r),
                },
            )
        )
    return objects


def _stix_bundle(objects: list[dict]) -> dict:
    """Wrap indicator objects in a bundle whose id is a function of the objects."""
    # The bundle id is part of the bytes hashed for the ETag, so it has to be a
    # pure function of the page. A random id made every unchanged page miss 304.
    canonical = json.dumps(objects, sort_keys=True, separators=(",", ":"))
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_URL, canonical)}",
        "spec_version": "2.1",
        "objects": objects,
    }


_STIX_EPOCH = "1970-01-01T00:00:00.000Z"


def _stix_timestamp(value: str | None) -> str:
    """Stored timestamp -> STIX 2.1 timestamp (RFC 3339, UTC, ``Z`` suffix).

    Legacy rows hold naive local time (written by ``datetime.now()``); newer
    rows carry an explicit offset. Both are converted to UTC.
    """
    parsed = parse_feed_timestamp(value)
    if parsed is None:
        return _STIX_EPOCH
    return parsed.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _hash_pattern_key(algorithm: str) -> str:
    """STIX pattern key. MD5 is a bare identifier; the others are quoted strings."""
    return "MD5" if algorithm == "MD5" else f"'{algorithm}'"


def _row_to_stix_pattern(r: dict) -> str | None:
    t = r["type"]
    raw = r.get("value")
    if not isinstance(raw, str):
        return None
    # STIX string literals escape backslash and single quote with a backslash.
    # Backslash must go first, or the quote's own escape would be re-escaped
    # and a value ending in a backslash could close the literal early.
    v = raw.replace("\\", "\\\\").replace("'", "\\'")
    if t == "ip":
        family = ip_observable_type(raw)
        return f"[{family}:value = '{v}']" if family else None
    if t == "domain":
        return f"[domain-name:value = '{v}']"
    if t == "url":
        return f"[url:value = '{v}']"
    if t == "hash":
        algorithm = determine_hash_type(raw)
        if algorithm is None:
            return None
        return f"[file:hashes.{_hash_pattern_key(algorithm)} = '{v}']"
    return None
