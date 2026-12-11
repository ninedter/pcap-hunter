"""Immutable analysis snapshots with complete, bounded, typed evidence queries."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime

from fastapi import HTTPException

from app.agents.registry import AgentRegistry, canonical, digest
from app.analysis.destination_processes import observation_key
from app.analysis.process_correlation import process_instance
from app.database.evidence_store import EvidenceStore
from app.database.evidence_store import safe_data as safe_data
from app.services.lineage import read_flow_lineage

_MAX_RESPONSE_BYTES = 1024 * 1024


def _retained_instance_key(obs):
    instance = process_instance(obs) if isinstance(obs, dict) else None
    return instance.key() if instance and isinstance(obs.get("frames"), list) and obs["frames"] else None


@dataclass(frozen=True)
class AnalysisRef:
    id: str
    case_id: str


def analysis_ref(repo, analysis_id):
    with closing(repo._get_conn()) as conn, conn:
        row = conn.execute("SELECT id,case_id FROM analyses WHERE id=?", (analysis_id,)).fetchone()
    return AnalysisRef(row["id"], row["case_id"]) if row else None


class EvidenceService:
    def __init__(self, repo):
        self.repo = repo
        self.registry = AgentRegistry(repo)

    def capture(self, analysis, *, provenance=None, connection=None):
        """Capture a snapshot through the database store in the caller's transaction."""
        return EvidenceStore(self.repo).capture(analysis, provenance=provenance, connection=connection)

    def manifest(self, analysis, snapshot_id=None):
        store = EvidenceStore(self.repo)
        with self.registry.connection() as conn:
            if snapshot_id is None:
                # Saving A, then B, then A reuses A's snapshot without moving created_at.
                # The store already resolves that sequence from the current analysis row.
                # The snapshot list, the analysis row and its IOCs are separate statements;
                # one read transaction keeps a concurrent save from mixing two revisions.
                conn.execute("BEGIN")
                current = store._current_manifest(conn, analysis.id)
                if current is not None:
                    return current
            else:
                row = conn.execute(
                    "SELECT manifest FROM evidence_snapshots WHERE analysis_id=? AND snapshot_id=?",
                    (analysis.id, snapshot_id),
                ).fetchone()
                if row:
                    return json.loads(row[0])
                return self._missing()
        return self.capture(self.repo.get_analysis(analysis.id))

    @staticmethod
    def _missing():
        raise HTTPException(404, "snapshot_not_found")

    def query(
        self,
        analysis,
        actor,
        *,
        kind="evidence",
        limit=100,
        cursor=None,
        snapshot_id=None,
        order_by_severity=False,
        include_processes=False,
        **filters,
    ):
        if kind not in {"evidence", "flows"} or not 1 <= limit <= 200:
            raise HTTPException(422, "invalid_evidence_query")
        columns = {
            "type": "type",
            "value": "value",
            "protocol": "protocol",
            "source": "source",
            "destination": "destination",
            "start": "json_extract(record, '$.first_ts')",
            "end": "json_extract(record, '$.first_ts')",
        }
        allowed = set(columns)
        if include_processes and kind == "flows":
            allowed.update(("endpoint", "process_key", "instance_key"))
        if set(filters) - allowed:
            raise HTTPException(422, "unknown_evidence_filter")
        filters = {k: str(v) for k, v in filters.items() if v is not None and v != ""}
        if any(len(v) > 512 for v in filters.values()):
            raise HTTPException(422, "evidence_filter_too_long")
        for key in ("process_key", "instance_key"):
            if key in filters and (
                not re.fullmatch(r"[0-9a-f]{32}", filters[key]) or not filters.get("endpoint") or not snapshot_id
            ):
                raise HTTPException(422, "invalid_destination_process_filter")
        if "protocol" in filters:
            filters["protocol"] = filters["protocol"].upper()
        for name in ("start", "end"):
            if name in filters:
                try:
                    parsed = datetime.fromisoformat(filters[name].replace("Z", "+00:00"))
                    if kind != "flows" or parsed.tzinfo is None:
                        raise ValueError
                    filters[name] = parsed.timestamp()
                except ValueError:
                    raise HTTPException(422, "UTC_or_offset_flow_time_required") from None
        if "start" in filters and "end" in filters and filters["start"] > filters["end"]:
            raise HTTPException(422, "invalid_flow_time_range")
        binding_parts = [actor, analysis.id, kind, filters]
        if order_by_severity:
            binding_parts.append("severity")
        binding = digest(binding_parts)
        offset = 0
        if cursor:
            try:
                if len(cursor) > 2048:
                    raise ValueError
                encoded, signature = cursor.split(".")
                expected = hmac.new(self.registry.cursor_key, encoded.encode(), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, signature):
                    raise ValueError
                data = json.loads(base64.urlsafe_b64decode(encoded))
                if data["binding"] != binding or type(data["offset"]) is not int or data["offset"] < 0:
                    raise ValueError
                if snapshot_id and snapshot_id != data["snapshot_id"]:
                    raise ValueError
                snapshot_id, offset = data["snapshot_id"], data["offset"]
            except (ValueError, KeyError, TypeError):
                raise HTTPException(422, "invalid_evidence_cursor") from None
        manifest = self.manifest(analysis, snapshot_id)
        clauses = ["analysis_id=?", "snapshot_id=?", "kind=?"]
        params = [analysis.id, manifest["snapshot_id"], kind]
        for name, value in filters.items():
            if name == "protocol" and value == "UNKNOWN" and "endpoint" in filters:
                clauses.append("protocol IN ('', 'UNKNOWN')")
                continue
            if name == "endpoint":
                clauses.append("(source=? OR destination=?)")
                params.extend([value, value])
                continue
            if name == "process_key":
                clauses.append(
                    "EXISTS (SELECT 1 FROM json_each(record, '$.processes') p "
                    "WHERE observation_key(p.value, position)=?)"
                )
                params.append(value)
                continue
            if name == "instance_key":
                clauses.append(
                    "EXISTS (SELECT 1 FROM json_each(record, '$.processes') p WHERE instance_key(p.value)=?)"
                )
                params.append(value)
                continue
            operator = ">=" if name == "start" else "<=" if name == "end" else "="
            clauses.append(columns[name] + operator + "?")
            params.append(value)
        where = " AND ".join(clauses)
        total, rows = self._page(
            where,
            params,
            limit,
            offset,
            order_by_severity=order_by_severity,
            filter_by_process="process_key" in filters or "instance_key" in filters,
        )
        items, size = [], 0
        for row in rows:
            size += len(row[0].encode())
            if size > _MAX_RESPONSE_BYTES:
                break
            item = self._decode_record(row[0], include_processes=include_processes)
            # Mark the exact observations selected by the query on this snapshot and flow.
            if "instance_key" in filters or "process_key" in filters:
                matched = [
                    i
                    for i, obs in enumerate(item.get("processes", []))
                    if ("instance_key" not in filters or _retained_instance_key(obs) == filters["instance_key"])
                    and ("process_key" not in filters or observation_key(obs, row[1]) == filters["process_key"])
                ]
                size += len(',"matching_process_indices":') + len(canonical(matched))
                if size > _MAX_RESPONSE_BYTES:
                    break
                item["matching_process_indices"] = matched
            items.append(item)
        if rows and not items:
            raise HTTPException(413, "evidence_record_exceeds_response_limit")
        next_cursor = None
        if offset + len(items) < total:
            encoded = base64.urlsafe_b64encode(
                canonical(
                    {"binding": binding, "snapshot_id": manifest["snapshot_id"], "offset": offset + len(items)}
                ).encode()
            ).decode()
            next_cursor = (
                encoded + "." + hmac.new(self.registry.cursor_key, encoded.encode(), hashlib.sha256).hexdigest()
            )
        return {
            "schema_version": "1",
            "analysis_id": analysis.id,
            "snapshot_id": manifest["snapshot_id"],
            "items": items,
            "returned_count": len(items),
            "total_matching": total,
            "next_cursor": next_cursor,
            "coverage": manifest["coverage"],
            "warnings": manifest["warnings"],
            "untrusted_data": True,
        }

    def _page(self, where, params, limit, offset, *, order_by_severity=False, filter_by_process=False):
        order = "position"
        if order_by_severity:
            order = (
                "CASE json_extract(record, '$.severity') "
                "WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 "
                "ELSE 4 END, position"
            )
        try:
            with self.registry.connection() as conn:
                if filter_by_process:
                    conn.create_function(
                        "instance_key", 1, lambda raw: _retained_instance_key(json.loads(raw)), deterministic=True
                    )
                    conn.create_function(
                        "observation_key", 2, lambda raw, pos: observation_key(json.loads(raw), pos), deterministic=True
                    )
                deadline = time.monotonic() + 3
                conn.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
                total = conn.execute("SELECT count(*) FROM evidence_records WHERE " + where, params).fetchone()[0]
                rows = conn.execute(
                    "SELECT record,position FROM evidence_records WHERE "
                    + where
                    + f" ORDER BY {order} LIMIT ? OFFSET ?",
                    params + [limit, offset],
                ).fetchall()
                return total, rows
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc):
                raise HTTPException(503, "evidence_query_time_budget_exceeded") from None
            raise

    def record(self, analysis, record_id, snapshot_id=None, *, include_processes=False):
        manifest = self.manifest(analysis, snapshot_id)
        with self.registry.connection() as conn:
            row = conn.execute(
                "SELECT record FROM evidence_records WHERE analysis_id=? AND snapshot_id=? AND id=?",
                (analysis.id, manifest["snapshot_id"], record_id),
            ).fetchone()
        if not row:
            raise HTTPException(404, "evidence_not_found")
        if len(row[0].encode()) > _MAX_RESPONSE_BYTES:
            raise HTTPException(413, "evidence_record_exceeds_response_limit")
        return self._decode_record(row[0], include_processes=include_processes)

    @staticmethod
    def _decode_record(raw, *, include_processes=False):
        payload = json.loads(raw)
        if not include_processes:
            payload.pop("processes", None)
            payload.pop("processes_truncated", None)
        if "lineage" in payload:
            lineage = read_flow_lineage(payload.pop("lineage"))
            if lineage is not None:
                payload["lineage"] = lineage
        return payload
