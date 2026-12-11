"""Database-owned immutable evidence capture and serialization."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from urllib.parse import urlencode

from app.analysis.destination_processes import MAX_FINDINGS_PER_PROCESS, destination_processes, process_endpoints
from app.analysis.process_correlation import correlate_finding_processes, process_instance
from app.contracts.blobs import decode_blob, encode_blob
from app.contracts.findings import Finding
from app.contracts.ja3 import ja3_artifact_contexts
from app.services.lineage import flow_lineage_payload
from app.utils.ioc_export import file_hash_contexts

_FLOW_FIELDS = ("src", "dst", "sport", "dport", "proto", "count", "bytes", "first_ts", "last_ts")
_ARTIFACT_TYPES = {"ips": "ip", "domains": "domain", "urls": "url", "macs": "mac"}
_DETECTOR_PART_BYTES = 128 * 1024


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def utcnow() -> datetime:
    return datetime.now(UTC)


def detector_parts(value, locator=""):
    """Keep large detector collections pageable without discarding their data.

    Locators use JSON Pointer escaping. Oversized text leaves carry ordered
    fragments so a client can reconstruct the original value.
    """
    if len(canonical(value).encode()) <= _DETECTOR_PART_BYTES:
        yield locator, value
    elif isinstance(value, dict):
        for key, child in value.items():
            escaped = str(key).replace("~", "~0").replace("/", "~1")
            yield from detector_parts(child, locator + "/" + escaped)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from detector_parts(child, locator + "/" + str(index))
    elif isinstance(value, str):
        # At most 64 KiB UTF-8 per fragment, including non-ASCII text.
        width = 16384
        total = (len(value) + width - 1) // width
        for index in range(total):
            yield (
                locator,
                {"text_fragment": value[index * width : (index + 1) * width], "part": index + 1, "parts": total},
            )
    else:
        raise ValueError("unsupported oversized detector record")


def safe_data(value):
    """Remove server paths/configuration; retain evidence values as untrusted data."""
    if isinstance(value, dict):
        return {
            str(k): safe_data(v)
            for k, v in value.items()
            if str(k).lower()
            not in {"path", "pcap_path", "file_path", "zeek_log_paths", "api_key", "password", "secret"}
            and not str(k).startswith("cfg_")
        }
    if isinstance(value, (tuple, list)):
        return [safe_data(v) for v in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value if value is None or isinstance(value, (str, int, float, bool)) else str(value)


class EvidenceStore:
    """Capture snapshots in the caller's transaction using prepared, immutable record rows."""

    def __init__(self, repo):
        self.repo = repo

    @contextmanager
    def _connection(self, *, write=False):
        conn = self.repo._get_conn()
        try:
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def prepare(self, analysis, *, provenance=None):
        features = analysis.features or {}
        artifacts = analysis.session_artifacts or {}
        seen = set()
        evidence = []
        for ioc in analysis.iocs:
            row = {
                "type": ioc.ioc_type.value,
                "value": ioc.value,
                "context": ioc.context,
                "severity": ioc.severity.value,
            }
            evidence.append(row)
            seen.add((row["type"], row["value"]))
        for key, kind in _ARTIFACT_TYPES.items():
            for value in (features.get("artifacts") or {}).get(key) or []:
                if (kind, str(value)) not in seen:
                    evidence.append(
                        {
                            "type": kind,
                            "value": str(value),
                            "context": "Observed in saved capture",
                            "severity": "observed",
                        }
                    )
                    seen.add((kind, str(value)))
        for value, context in file_hash_contexts(features).items():
            if ("hash", value) not in seen:
                evidence.append({"type": "hash", "value": value, "context": context, "severity": "observed"})
        for value, context in ja3_artifact_contexts(features.get("artifacts") or {}).items():
            if ("ja3", value) not in seen:
                evidence.append({"type": "ja3", "value": value, "context": context, "severity": "observed"})
        detector_data = {
            "dns": analysis.dns_analysis,
            "tls": analysis.tls_analysis,
            "yara": analysis.yara_results,
            "beacon": artifacts.get("beacon_records") or features.get("beacon_records"),
            "attack_mapping": analysis.attack_mapping,
            "http": features.get("http_analysis"),
            "notice": features.get("notice_analysis"),
            "files": features.get("zeek_file_hashes"),
            "ja3": {"malware_ja3": matches}
            if (matches := (artifacts.get("ja3_analysis") or {}).get("malware_ja3"))
            else None,
        }
        chunked_detectors = False
        for kind, data in detector_data.items():
            if data:
                for key, value in data.items() if isinstance(data, dict) else [("records", data)]:
                    value = safe_data(value)
                    chunked = len(canonical(value).encode()) > _DETECTOR_PART_BYTES
                    chunked_detectors |= chunked
                    for locator, part in detector_parts(value):
                        evidence.append(
                            {
                                "type": kind,
                                "value": str(key),
                                "context": {"locator": locator, "data": part} if chunked else part,
                                "severity": "observed",
                            }
                        )
        source_flows = [flow if isinstance(flow, dict) else {} for flow in features.get("flows") or []]
        flows = []
        for flow in source_flows:
            row = safe_data({key: flow.get(key) for key in _FLOW_FIELDS})
            if flow.get("processes"):
                row["processes"] = safe_data(flow["processes"])
            if flow.get("processes_truncated"):
                row["processes_truncated"] = True
            if lineage := flow_lineage_payload(flow):
                row["lineage"] = json.loads(encode_blob("flow_lineage", lineage))
            flows.append(row)
        stages = list(artifacts.get("pipeline_stages") or [])
        warnings = list(artifacts.get("pipeline_warnings") or [])
        if chunked_detectors:
            warnings.append("detector_evidence_chunked_with_locators")
        provenance = provenance or {}
        # Legacy data has no trustworthy ingest-time tool/version receipt.
        coverage = {
            "saved_evidence": "complete",
            "packet_parse": "partial_or_unknown",
            "packet_count": analysis.packet_count,
            "flow_count": len(flows),
            "sampled_packets": any(flow.get("pkt_times") for flow in source_flows),
            "pipeline_stages": stages,
            "parser_limit": provenance.get("options", {}).get("pyshark_packet_limit"),
            "provenance": "ingest_receipt" if provenance else "legacy_saved_analysis",
        }
        if process_info := (features.get("parse_stats") or {}).get("process_info"):
            coverage["process_info"] = safe_data(process_info)
        manifest = {
            "schema_version": "1",
            "analysis_id": analysis.id,
            "case_id": analysis.case_id,
            "input_sha256": analysis.pcap_hash or None,
            "analyzed_at": analysis.analyzed_at.isoformat(),
            "evidence_count": len(evidence),
            "flow_count": len(flows),
            "coverage": coverage,
            "warnings": warnings,
            "provenance": safe_data(provenance),
            "artifact_hashes": {key: digest(safe_data(data)) for key, data in detector_data.items() if data},
        }
        evidence = safe_data(evidence)
        snapshot_id = digest({"manifest": manifest, "evidence": evidence, "flows": flows})
        manifest["snapshot_id"] = snapshot_id
        records = []
        for kind, rows in (("evidence", evidence), ("flows", flows)):
            for position, raw in enumerate(rows):
                record_id = digest([analysis.id, snapshot_id, kind, position, raw])[:32]
                row = raw | {
                    "schema_version": 1,
                    "id": record_id,
                    "analysis_id": analysis.id,
                    "snapshot_id": snapshot_id,
                    "source_artifact_sha256": analysis.pcap_hash or None,
                    "investigate_url": "/investigate?"
                    + urlencode({"analysis_id": analysis.id, "evidence_id": record_id, "snapshot_id": snapshot_id}),
                }
                records.append(
                    (
                        analysis.id,
                        snapshot_id,
                        kind,
                        position,
                        record_id,
                        str(row.get("type", "flow")),
                        str(row.get("value", "")),
                        str(row.get("proto") or "").upper(),
                        str(row.get("src") or ""),
                        str(row.get("dst") or ""),
                        canonical(row),
                    )
                )
        return manifest, canonical(manifest), records

    def persist(self, prepared, *, connection=None):
        manifest, manifest_json, records = prepared
        with self._connection(write=True) if connection is None else nullcontext(connection) as conn:
            if conn.execute(
                "SELECT 1 FROM evidence_snapshots WHERE analysis_id=? AND snapshot_id=?",
                (manifest["analysis_id"], manifest["snapshot_id"]),
            ).fetchone():
                return manifest
            conn.execute(
                "INSERT INTO evidence_snapshots VALUES (?,?,?,?,?)",
                (
                    manifest["analysis_id"],
                    manifest["snapshot_id"],
                    manifest["case_id"],
                    manifest_json,
                    utcnow().isoformat(),
                ),
            )
            conn.executemany("INSERT INTO evidence_records VALUES (?,?,?,?,?,?,?,?,?,?,?)", records)
        return manifest

    @staticmethod
    def _annotated_flows(conn: sqlite3.Connection, analysis_id: str, snapshot_id: str, endpoint="", protocol=""):
        clauses = ["analysis_id=?", "snapshot_id=?", "kind='flows'"]
        params = [analysis_id, snapshot_id]
        if endpoint:
            clauses.append("(source=? OR destination=?)")
            params.extend([endpoint, endpoint])
        if protocol == "UNKNOWN":
            clauses.append("protocol IN ('', 'UNKNOWN')")
        elif protocol:
            clauses.append("protocol=?")
            params.append(protocol)
        clauses.append("json_type(record,'$.processes')='array'")
        rows = conn.execute(
            "SELECT position,json_extract(record,'$.processes') AS processes,"
            "json_extract(record,'$.processes_truncated') AS partial FROM evidence_records WHERE "
            + " AND ".join(clauses)
            + " ORDER BY position",
            params,
        )
        return [
            {
                "position": row["position"],
                "processes": json.loads(row["processes"]),
                "processes_truncated": bool(row["partial"]),
            }
            for row in rows
        ]

    def _current_manifest(self, conn, analysis_id, analysis=None):
        snapshots = conn.execute(
            "SELECT snapshot_id,manifest FROM evidence_snapshots WHERE analysis_id=? "
            "ORDER BY created_at DESC,rowid DESC LIMIT 2",
            (analysis_id,),
        ).fetchall()
        if not snapshots:
            return None
        manifest = json.loads(snapshots[0]["manifest"])
        if len(snapshots) > 1:
            # Saving A, then B, then A reuses A's immutable snapshot without changing creation order.
            if analysis is None:
                row = conn.execute("SELECT * FROM analyses WHERE id=?", (analysis_id,)).fetchone()
                analysis = self.repo._row_to_analysis(dict(row), conn)
            provenance = (analysis.session_artifacts or {}).get("evidence_provenance")
            manifest = self.prepare(analysis, provenance=provenance)[0]
            if not conn.execute(
                "SELECT 1 FROM evidence_snapshots WHERE analysis_id=? AND snapshot_id=?",
                (analysis_id, manifest["snapshot_id"]),
            ).fetchone():
                return None
        return manifest

    def finding_analysis(self, analysis_id):
        """Pin a Findings-to-map pivot to the same transaction as the finding citations."""
        with self._connection() as conn:
            conn.execute("BEGIN")
            row = conn.execute("SELECT * FROM analyses WHERE id=?", (analysis_id,)).fetchone()
            if row is None:
                return None, None
            analysis = self.repo._row_to_analysis(dict(row), conn)
            manifest = self._current_manifest(conn, analysis_id, analysis)
            return analysis, manifest["snapshot_id"] if manifest else None

    def destination_processes(self, analysis_id: str, endpoint: str, protocol: str):
        # Read the finding citations and flow observations from one database revision.
        with self._connection() as conn:
            conn.execute("BEGIN")
            manifest = self._current_manifest(conn, analysis_id)
            if manifest is None:
                return None
            snapshot_id = manifest["snapshot_id"]
            coverage = manifest["coverage"].get("process_info") or {}
            flows, findings = [], []
            if coverage.get("identified_frames") != 0:
                flows = self._annotated_flows(conn, analysis_id, snapshot_id, endpoint, protocol)
            if flows:
                row = conn.execute("SELECT findings_json FROM analyses WHERE id=?", (analysis_id,)).fetchone()
                findings = [Finding.from_dict(f) for f in decode_blob("findings", row[0]) or []]
            evidence = destination_processes(
                flows, findings, coverage, lambda: self._annotated_flows(conn, analysis_id, snapshot_id)
            )
            return {"snapshot_id": snapshot_id, **evidence}

    @staticmethod
    def _process_endpoints(conn, analysis_id, snapshot_id, instance_key, protocol, partial):
        sql = (
            "SELECT source,destination,protocol,json_extract(record,'$.count'),json_extract(record,'$.bytes'),"
            "json_extract(record,'$.processes'),json_extract(record,'$.processes_truncated') FROM evidence_records "
            "WHERE analysis_id=? AND snapshot_id=? AND kind='flows' AND json_array_length(record,'$.processes')>0"
        )
        return process_endpoints(conn.execute(sql, (analysis_id, snapshot_id)), instance_key, protocol, partial)

    def frame_candidate(self, analysis_id, snapshot_id, flow_id, frame, index):
        """Resolve a recorded candidate on exactly one saved frame before offering cross-flow pivots."""
        with self._connection() as conn:
            conn.execute("BEGIN")
            row = conn.execute(
                "SELECT json_extract(r.record,'$.processes'),s.manifest FROM evidence_records r "
                "JOIN evidence_snapshots s USING(analysis_id,snapshot_id) "
                "WHERE r.analysis_id=? AND r.snapshot_id=? AND r.id=? AND r.kind='flows'",
                (analysis_id, snapshot_id, flow_id),
            ).fetchone()
            observations = json.loads(row[0]) if row and row[0] else []
            if not 0 <= index < len(observations) or frame not in observations[index].get("frames", []):
                return None
            instance = process_instance(observations[index])
            result = dict(
                identity="incomplete",
                instance_key=None,
                findings=None,
                findings_limited=False,
                endpoints=[],
                endpoint_count=0,
                partial=False,
            )
            if instance is None:
                return result
            coverage = json.loads(row[1])["coverage"].get("process_info") or {}
            key = instance.key()
            endpoints, partial, conflict = self._process_endpoints(
                conn, analysis_id, snapshot_id, key, "", bool(coverage.get("partial"))
            )
            if conflict:
                result["identity"] = "conflict"
                return result
            # The existing map has the complete inventory. Keep the frame dialog compact.
            result.update(
                identity="resolved",
                instance_key=key,
                endpoints=endpoints[:6],
                endpoint_count=len(endpoints),
                partial=partial,
            )
            row = conn.execute("SELECT * FROM analyses WHERE id=?", (analysis_id,)).fetchone()
            if row is None:
                return result
            analysis = self.repo._row_to_analysis(dict(row), conn)
            manifest = self._current_manifest(conn, analysis_id, analysis)
            if not manifest or manifest["snapshot_id"] != snapshot_id:
                return result
            correlations = correlate_finding_processes(
                analysis.features or {}, analysis.findings, include_instances=True
            )
            titles = {f.id: f.title for f in analysis.findings}
            supports = next((i["findings"] for i in correlations["instances"] if i["instance_key"] == key), [])
            result.update(
                findings=[
                    dict(id=s["finding_id"], title=titles[s["finding_id"]], basis="direct" if s["frames"] else "shared")
                    for s in supports[:MAX_FINDINGS_PER_PROCESS]
                ],
                findings_limited=correlations["instances_limited"] or len(supports) > MAX_FINDINGS_PER_PROCESS,
            )
            return result

    def process_destinations(self, analysis_id, snapshot_id, instance_key, protocol=""):
        """Group each matching immutable flow once per endpoint, regardless of packet direction."""
        with self._connection() as conn:
            conn.execute("BEGIN")
            row = conn.execute(
                "SELECT manifest FROM evidence_snapshots WHERE analysis_id=? AND snapshot_id=?",
                (analysis_id, snapshot_id),
            ).fetchone()
            if row is None:
                return None
            manifest = json.loads(row[0])
            partial = bool((manifest["coverage"].get("process_info") or {}).get("partial"))
            ordered, partial, _ = self._process_endpoints(
                conn, analysis_id, snapshot_id, instance_key, protocol, partial
            )
            osint = {}
            if ordered:
                row = conn.execute("SELECT osint_json FROM analyses WHERE id=?", (analysis_id,)).fetchone()
                if row:
                    osint = decode_blob("osint", row[0]) or {}
            return {"snapshot_id": manifest["snapshot_id"], "endpoints": ordered, "partial": partial}, osint

    def capture(self, analysis, *, provenance=None, connection=None):
        prepared = self.prepare(analysis, provenance=provenance)
        return self.persist(prepared, connection=connection)
