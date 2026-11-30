"""Database-owned immutable evidence capture and serialization."""

from __future__ import annotations

import hashlib
import json
import math
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from urllib.parse import urlencode

_FLOW_FIELDS = ("src", "dst", "sport", "dport", "proto", "count", "bytes", "first_ts", "last_ts")
_ARTIFACT_TYPES = {"ips": "ip", "domains": "domain", "hashes": "hash", "ja3": "ja3", "urls": "url", "macs": "mac"}
_DETECTOR_PART_BYTES = 128 * 1024


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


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
    """Capture snapshots in the caller's transaction without importing adapters."""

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

    def capture(self, analysis, *, provenance=None, connection=None):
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
        detector_data = {
            "dns": analysis.dns_analysis,
            "tls": analysis.tls_analysis,
            "yara": analysis.yara_results,
            "beacon": artifacts.get("beacon_records") or features.get("beacon_records"),
            "attack_mapping": analysis.attack_mapping,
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
        # Snapshot identity uses this allowlist only. Uid, frames, and transport
        # ride in a separate lineage document so existing snapshot ids stay stable.
        flows = [safe_data({key: flow.get(key) for key in _FLOW_FIELDS}) for flow in source_flows]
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
            "sampled_packets": any(f.get("pkt_times") for f in features.get("flows") or []),
            "pipeline_stages": stages,
            "parser_limit": provenance.get("options", {}).get("pyshark_packet_limit"),
            "provenance": "ingest_receipt" if provenance else "legacy_saved_analysis",
        }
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
        snapshot_id = digest({"manifest": manifest, "evidence": safe_data(evidence), "flows": flows})
        manifest["snapshot_id"] = snapshot_id
        with self._connection(write=True) if connection is None else nullcontext(connection) as conn:
            if conn.execute(
                "SELECT 1 FROM evidence_snapshots WHERE analysis_id=? AND snapshot_id=?", (analysis.id, snapshot_id)
            ).fetchone():
                return manifest
            conn.execute(
                "INSERT INTO evidence_snapshots VALUES (?,?,?,?,?)",
                (analysis.id, snapshot_id, analysis.case_id, canonical(manifest), utcnow().isoformat()),
            )
            for kind, rows in (("evidence", evidence), ("flows", flows)):
                for position, raw in enumerate(rows):
                    row = safe_data(raw)
                    record_id = digest([analysis.id, snapshot_id, kind, position, row])[:32]
                    row |= {
                        "schema_version": 1,
                        "id": record_id,
                        "analysis_id": analysis.id,
                        "snapshot_id": snapshot_id,
                        "source_artifact_sha256": analysis.pcap_hash or None,
                        "investigate_url": "/investigate?"
                        + urlencode({"analysis_id": analysis.id, "evidence_id": record_id, "snapshot_id": snapshot_id}),
                    }
                    if kind == "flows":
                        from app.contracts.blobs import encode_blob

                        from app.services.lineage import flow_lineage_payload

                        row["lineage"] = json.loads(
                            encode_blob("flow_lineage", flow_lineage_payload(source_flows[position]))
                        )
                    conn.execute(
                        "INSERT INTO evidence_records VALUES (?,?,?,?,?,?,?,?,?,?,?)",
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
                        ),
                    )
        return manifest
