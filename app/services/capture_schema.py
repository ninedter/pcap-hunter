"""Validate detector evidence before passing it to trusted analysis consumers."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app import config as C
from app.contracts.epoch import TSHARK_EPOCH_TEXT, exact_epoch
from app.contracts.tls import MAX_CERTIFICATE_ALERTS
from app.pipeline.dns_analysis import MAX_DGA_RESULTS, MAX_FAST_FLUX_RESULTS, MAX_TOP_QUERIED, MAX_TUNNELING_RESULTS
from app.pipeline.frame_numbering import valid_saved as _frame_numbering
from app.pipeline.http_analysis import MAX_HTTP_FINDINGS
from app.pipeline.process_info import MAX_FLOW_PROCESSES, MAX_PROCESS_FRAMES
from app.pipeline.tls_certs import MAX_CERT_OBSERVATIONS, MAX_SERVER_IPS_PER_CERT, MAX_ZEEK_SSL_ENTRIES
from app.pipeline.zeek_notice import ACTIONABLE_SEVERITIES

MAX_STRING = 64 * 1024
MAX_EVIDENCE_REFS = 20

Check = Callable[[Any], bool]
Shape = dict[str, Check]


def _uint(value: Any) -> bool:
    return type(value) is int and 0 <= value < 2**64


def _int(value: Any) -> bool:
    return type(value) is int and -(2**63) <= value < 2**63


def _number(value: Any) -> bool:
    return type(value) in (float, int) and abs(value) < 2**64 and math.isfinite(value)


def _ratio(value: Any) -> bool:
    return _number(value) and 0 <= value <= 1


def _epoch(value: Any) -> bool:
    """Signed epoch seconds that every timestamp consumer can turn into a calendar date."""
    return _number(value) and C.MIN_EPOCH_SECONDS <= value < C.MAX_EPOCH_SECONDS


def _boolean(value: Any) -> bool:
    return type(value) is bool


def _text(width: int) -> Check:
    return lambda value: (
        isinstance(value, str) and len(value) <= width and (value.isascii() or not _SURROGATE.search(value))
    )


_SURROGATE = re.compile(r"[\ud800-\udfff]")
_SHORT = _text(256)
_LONG = _text(MAX_STRING)


def _nullable(check: Check) -> Check:
    return lambda value: value is None or check(value)


def _array(check: Check, cap: int) -> Check:
    return lambda value: isinstance(value, list) and len(value) <= cap and all(check(item) for item in value)


def _mapping(check: Check, cap: int) -> Check:
    return lambda value: (
        isinstance(value, dict)
        and len(value) <= cap
        and all(_SHORT(key) and check(item) for key, item in value.items())
    )


def _group(check: Check, names: str) -> Shape:
    return dict.fromkeys(names.split(), check)


def _row(shape: Shape, required: str = "") -> Check:
    keys = frozenset(required.split())
    return lambda value: (
        isinstance(value, dict)
        and keys <= value.keys()
        and all(key in shape and shape[key](item) for key, item in value.items())
    )


def _hex(length: int, *, blank: bool = False) -> Check:
    pattern = re.compile(rf"[0-9a-f]{{{length}}}")
    return lambda value: isinstance(value, str) and ((blank and not value) or pattern.fullmatch(value) is not None)


def _port(value: Any) -> bool:
    # Zeek may expose ports as strings (TSV) or numbers (JSON and Pandas).
    return (
        value in ("", "-")
        or (_SHORT(value) and value.isascii() and value.isdecimal() and int(value) <= 65535)
        or (_number(value) and 0 <= value <= 65535 and value == int(value))
    )


def _frame(value: Any) -> bool:
    return _uint(value) and value > 0


def _tshark_count(value: Any) -> bool:
    return _uint(value) or (
        isinstance(value, str)
        and (value == "" or (len(value) <= 20 and value.isascii() and value.isdecimal() and _uint(int(value))))
    )


def _tshark_epoch(value: Any) -> bool:
    if isinstance(value, str):
        # Read the decimal text exactly, as the narrator and capture metrics do.
        return value == "" or (TSHARK_EPOCH_TEXT.fullmatch(value) is not None and exact_epoch(value) is not None)
    return _epoch(value)


_EVIDENCE_REF = _row(
    {
        "source": _SHORT,
        **_group(_nullable(_SHORT), "src dst uid"),
        **_group(_nullable(_epoch), "t0 t1"),
        "frames": _array(_frame, C.MAX_FLOW_SAMPLES),
    },
    "source",
)
_EVIDENCE = {"evidence": _array(_EVIDENCE_REF, MAX_EVIDENCE_REFS), "evidence_sampled": _boolean}
_ENDPOINTS = _group(_SHORT, "src dst")
_PROCESS = _row(
    {
        "role": lambda v: v in ("native", "darwin", "darwin_effective"),
        "pid": _nullable(_frame),
        "name": _nullable(_SHORT),
        "start_time": _nullable(_text(96)),
        "section": _nullable(_uint),
        "interface": _nullable(_uint),
        "count": _frame,
        "frames": _array(_frame, MAX_PROCESS_FRAMES),
        "single_frames": _array(_frame, MAX_PROCESS_FRAMES),
    },
    "role pid name start_time section interface count frames",
)
_PROCESS_COVERAGE = _row(
    _group(_uint, "examined marked identified_frames multiple_frames")
    | {"reader": lambda v: v in ("available", "darwin_only", "unsupported", "unannotated_format"), "partial": _boolean},
    "reader partial examined marked identified_frames multiple_frames",
)
_FLOW = _row(
    {
        **_ENDPOINTS,
        **_group(_SHORT, "sport dport proto mac_src mac_dst uid conn_uid"),
        **_group(_uint, "count bytes"),
        **_group(_frame, "frame_min frame_max"),
        **_group(_nullable(_epoch), "first_ts last_ts"),
        **_EVIDENCE,
        "transport": lambda value: value in (None, "", "tcp", "udp"),
        "processes_truncated": _boolean,
        "pkt_times": _array(_epoch, C.MAX_FLOW_SAMPLES),
        "pkt_lens": _array(_uint, C.MAX_FLOW_SAMPLES),
        "frames": _array(_frame, C.MAX_FLOW_SAMPLES),
    },
    "src dst sport dport proto count bytes",
)
_BEACON = _row(
    {
        **_ENDPOINTS,
        **_group(_SHORT, "dport proto aggregation"),
        **_group(_uint, "pkts connections"),
        **_group(_nullable(_number), "mean_gap std_gap cv entropy dominant_interval jitter_pct"),
        **_group(_nullable(_epoch), "first_ts last_ts"),
        **_EVIDENCE,
        "sport": _nullable(_SHORT),  # A connection series spans multiple ephemeral source ports.
        "score": _ratio,
    },
    "src dst score",
)

_DNS_DETECTION = {
    "domain": _SHORT,
    "score": _ratio,
    "reason": _LONG,
    **_group(_nullable(_epoch), "first_seen last_seen"),
    **_EVIDENCE,
}
_DNS_DGA = _row(
    _DNS_DETECTION
    | _group(_ratio, "consonant_ratio digit_ratio normalized_entropy")
    | {"entropy": _number, "length": _uint, "analyzed_label": _SHORT, "is_dga": _boolean},
    "domain score",
)
_DNS_TUNNEL = _row(
    _DNS_DETECTION
    | _group(_uint, "subdomain_count max_subdomain_length unique_subdomains query_volume")
    | {"avg_subdomain_length": _number, "txt_record_ratio": _ratio, "is_tunneling": _boolean},
    "domain score",
)
_DNS_FLUX = _row(
    _DNS_DETECTION
    | _group(_uint, "unique_ips ip_changes")
    | _group(_number, "min_ttl avg_ttl time_window")
    | {"is_fast_flux": _boolean},
    "domain score",
)
_DNS_VELOCITY = _row(
    _EVIDENCE
    | _group(_number, "duration_sec window_sec qps")
    | {"src": _SHORT, "queries": _uint, "score": _ratio, "is_suspicious": _boolean},
    "src score",
)
_DNS_NX_SOURCE = _row(
    _EVIDENCE
    | _group(_uint, "nxdomain_count total_queries")
    | {"src": _SHORT, "ratio": _ratio, "is_suspicious": _boolean},
    "src",
)
_DNS_TOP = _row({"domain": _SHORT, "count": _uint}, "domain count")
_DNS_ALERTS = _row(
    _group(_uint, "dga_count tunneling_count fast_flux_count high_velocity_sources")
    | {"nxdomain_suspicious": _boolean, "nxdomain_ratio": _ratio}
)

_TLS_OBSERVATION = _row(
    _group(_SHORT, "server_ip client_ip") | {"port": _port, "frame_number": _frame, "epoch": _epoch},
    "server_ip port",
)
_TLS_CERT = _row(
    _group(_LONG, "subject_cn subject_o issuer_cn issuer_o")
    | _group(
        _SHORT,
        "serial not_before not_after observed_at key_type signature_algorithm server_name dst_ip "
        "server_ip client_ip cert_role validity_reference",
    )
    | _group(_boolean, "is_self_signed is_expired is_not_yet_valid server_observations_truncated")
    | _group(_uint, "key_bits chain_length server_observations_cap")
    | {
        "fingerprint_sha256": _hex(64, blank=True),
        "fingerprint_sha1": _hex(40, blank=True),
        "dst_port": _port,
        "server_port": _port,
        "frame_number": _frame,
        "days_until_expiry": _nullable(_int),
        "risk_score": _number,
        "risk_reasons": _array(_LONG, 128),
        "sans": _array(_LONG, 256),
        "server_ips": _array(_SHORT, MAX_SERVER_IPS_PER_CERT),
        "server_observations": _array(_TLS_OBSERVATION, MAX_CERT_OBSERVATIONS),
    }
)
_TLS_SSL = _row(
    _ENDPOINTS
    | _group(_LONG, "subject issuer validation_status")
    | _group(_SHORT, "uid server_name not_valid_before not_valid_after version cipher curve")
    | {
        "port": _port,
        "client_port": _nullable(_port),
        "ts": _epoch,
        "issues": _array(_SHORT, 16),
        "has_issues": _boolean,
    }
)
_TLS_ALERT = _row(
    _EVIDENCE
    | _group(_SHORT, "type severity dst_ip server_name source")
    | {"cert": _LONG, "dst_port": _port, "fingerprint_sha256": _hex(64, blank=True), "timestamp": _nullable(_SHORT)},
    "type dst_ip",
)
_JA3_RECORD = _row(
    _group(_nullable(_SHORT), "src dst server_name version cipher uid ja3_client")
    | {
        "ja3": _SHORT,
        "ja3s": _SHORT,
        "sport": _nullable(_port),
        "dport": _nullable(_port),
        "ts": _nullable(_epoch),
        "ja3_malware": _nullable(_boolean),
        "ja3_notes": _nullable(_LONG),
    },
    "ja3 ja3s",
)
_JA3_MATCH = _row(_EVIDENCE | _group(_nullable(_SHORT), "src dst ja3 ja3_client"), "ja3")

_HTTP_ROW = _ENDPOINTS | _EVIDENCE | _group(_SHORT, "host uid") | {"uri": _LONG}
_HTTP_FINDINGS = {
    "ip_literal_hosts": _row(_HTTP_ROW | {"method": _SHORT}, "src dst host"),
    "basic_auth": _row(_HTTP_ROW | {"username": _LONG, "password_present": _boolean}, "src dst host"),
    "suspicious_user_agents": _row(
        _HTTP_ROW | {"user_agent": _LONG, "reason": _SHORT, "count": _nullable(_uint)},
        "src dst user_agent",
    ),
    # Without a request UID, the HTTP detector keys a series by its host and URI.
    "periodic_posts": _row(
        _HTTP_ROW | _group(_uint, "count sample_count") | {"score": _ratio, "mean_gap": _nullable(_number)},
        "src dst host uri score",
    ),
}
_HTTP_CAP = _row(
    _group(_uint, "cap population retained dropped") | {"dimension": _SHORT},
    "dimension cap population retained dropped",
)
# The notice detector indexes every required key, so a row without one would fail all notice findings.
_NOTICE = _row(
    _ENDPOINTS
    | _EVIDENCE
    | _group(_SHORT, "note severity role subject uid proto")
    | {"msg": _LONG, "ts": _nullable(_epoch), "count": _uint},
    "note severity src dst uid msg ts",
)


def _notice_finding(value: Any) -> bool:
    # Findings are the actionable notices, and each becomes a detector finding of that severity.
    return _NOTICE(value) and value["severity"] in ACTIONABLE_SEVERITIES


_CARVE = _row(
    _group(_SHORT, "src_ip dst_ip")
    | {"content_type": _LONG}
    | {
        "time": _nullable(_tshark_epoch),
        "tcp_stream": _tshark_count,
        "content_length": _tshark_count,
        "sha256": _hex(64),
    },
    "sha256",
)

_TIMING_SAFE_TEXT = _text(4096)
_YARA_STRING = _row({"offset": _uint, "identifier": _SHORT, "data": _LONG}, "offset identifier data")
_YARA_MATCH = _row(
    {
        "file_path": _TIMING_SAFE_TEXT,
        "file_hash": _hex(64, blank=True),
        "rule_name": _SHORT,
        "rule_tags": _array(_SHORT, 256),
        "strings": _array(_YARA_STRING, 10),
        "meta": _mapping(lambda value: _boolean(value) or _int(value) or _LONG(value), 256),
    },
    "rule_name",
)
_YARA_SCAN_FIELDS = (
    _group(_SHORT, "severity src_ip dst_ip content_type")
    | {"file_size": _uint, "tcp_stream": _tshark_count}
    | {
        "file_path": _TIMING_SAFE_TEXT,
        "file_hash": _hex(64, blank=True),
        "scan_time": _number,
        "error": _nullable(_LONG),
        "observed_time": _nullable(_tshark_epoch),
        "has_matches": _boolean,
    }
)
_TECHNIQUE = _row(
    _group(_SHORT, "technique_id technique_name tactic disposition")
    | _group(_array(_LONG, 256), "evidence data_components limitations references")
    | {"confidence": _ratio, "analytic_id": _nullable(_SHORT), "analyst_note": _LONG},
    "technique_id confidence",
)
_COUNT_MAP = _mapping(_uint, 256)
DUPLICATE_FEATURES = ("http_analysis", "notice_analysis", "zeek_file_hashes")


@dataclass
class EvidenceValidator:
    """Keep valid evidence and count rejected rows and malformed section values."""

    flow_rows: int
    analysis_rows: int
    dropped: int = 0

    def _object(self, fields: dict, key: str) -> dict:
        value = fields.get(key, {})
        if not isinstance(value, dict):
            self.dropped += 1
            value = fields[key] = {}
        return value

    def _fields(self, fields: dict, shape: Shape) -> None:
        for key, value in list(fields.items()):
            if key not in shape or not shape[key](value):
                del fields[key]
                self.dropped += 1

    def _rows(self, fields: dict, key: str, check: Check, cap: int) -> None:
        if key not in fields:
            return
        rows = fields[key]
        if not isinstance(rows, list):
            self.dropped += 1
            fields[key] = []
            return
        valid = []
        for row in rows:
            if len(valid) < cap and check(row):
                valid.append(row)
        self.dropped += len(rows) - len(valid)
        fields[key] = valid

    def _features(self, fields: dict) -> None:
        features = self._object(fields, "features")
        parsed_packets = 0

        def check_flow(row: Any) -> bool:
            nonlocal parsed_packets
            # Process evidence is optional. Reject a malformed sidecar without losing network totals.
            processes = row.pop("processes", None) if isinstance(row, dict) else None
            if not _FLOW(row):
                return False
            if processes is not None:
                if _array(_PROCESS, MAX_FLOW_PROCESSES)(processes) and all(
                    p["count"] <= row["count"]
                    and (p["pid"] or p["name"])
                    and 0 < len(p["frames"]) <= p["count"]
                    and p["frames"] == sorted(set(p["frames"]))
                    and set(p.get("single_frames", ())).issubset(p["frames"])
                    and all(
                        row.get("frame_min", 1) <= frame <= row.get("frame_max", 2**32 - 1) for frame in p["frames"]
                    )
                    for p in processes
                ):
                    row["processes"] = processes
                else:
                    row["processes_truncated"] = True
                    self.dropped += 1
            times, lengths, frames = (row.get(key, []) for key in ("pkt_times", "pkt_lens", "frames"))
            samples = max(len(times), len(frames))
            if len(times) != len(lengths) or samples > row["count"] or parsed_packets + row["count"] > self.flow_rows:
                return False
            parsed_packets += row["count"]
            return True

        self._rows(features, "flows", check_flow, self.flow_rows)
        artifacts = self._object(features, "artifacts")
        artifact_cap = 2 * self.flow_rows + 3 * self.analysis_rows + C.CARVE_MAX_FILES
        for key in list(artifacts):
            if key in ("ips", "domains", "urls", "hashes", "ja3", "macs"):
                self._rows(artifacts, key, _LONG, artifact_cap)
            else:
                self.dropped += 1
                del artifacts[key]

        stats = self._object(features, "parse_stats")
        self._fields(
            stats,
            _group(_uint, "lines_read skipped_lines")
            | _group(_boolean, "limit_reached timed_out scan_complete")
            | {
                "packet_limit": _nullable(_uint),
                "error": _nullable(_LONG),
                "process_info": _PROCESS_COVERAGE,
                "frame_numbering": _frame_numbering,
            },
        )
        coverage = self._object(self._object(features, "coverage"), "zeek")
        self._fields(
            coverage,
            dict.fromkeys(
                C.ZEEK_LOG_NAMES,
                _row(
                    _group(_uint, "total_rows loaded_rows analyzed_rows displayed_rows bad_lines")
                    | _group(_boolean, "analysis_truncated display_truncated")
                ),
            ),
        )
        lineage = self._object(features, "lineage")
        for key in list(lineage):
            if key in ("http", "notice", "files"):
                self._rows(lineage, key, _EVIDENCE_REF, self.analysis_rows)
            else:
                self.dropped += 1
                del lineage[key]
        base = {"flows", "artifacts", "parse_stats", "coverage", "lineage", *DUPLICATE_FEATURES}
        self._fields(features, dict.fromkeys(base, lambda _: True))
        coverage_parent = features.get("coverage")
        if isinstance(coverage_parent, dict):
            self._fields(coverage_parent, {"zeek": lambda _: True})

    def _dns(self, fields: dict) -> None:
        dns = self._object(fields, "dns_analysis")
        detections = {
            "dga_detections": (_DNS_DGA, MAX_DGA_RESULTS),
            "tunneling_detections": (_DNS_TUNNEL, MAX_TUNNELING_RESULTS),
            "fast_flux_detections": (_DNS_FLUX, MAX_FAST_FLUX_RESULTS),
            "top_queried": (_DNS_TOP, MAX_TOP_QUERIED),
            "query_velocity": (_DNS_VELOCITY, 20),
            "high_risk_domains": (_SHORT, 2 * self.analysis_rows),
            "dns_servers": (_SHORT, 10),
        }
        for key, (check, cap) in detections.items():
            self._rows(dns, key, check, cap)
        nxdomain = self._object(dns, "nxdomain_analysis")
        self._rows(nxdomain, "sources", _DNS_NX_SOURCE, 20)
        self._fields(
            nxdomain,
            {"nxdomain_count": _uint, "nxdomain_ratio": _ratio, "is_suspicious": _boolean, "sources": lambda _: True},
        )
        self._fields(
            dns,
            _group(_uint, "total_records records unique_domains unique_dns_servers")
            | _group(_nullable(_epoch), "first_record_ts last_record_ts")
            | {
                "error": _LONG,
                "skipped": _boolean,
                "alerts": _DNS_ALERTS,
                "nxdomain_analysis": lambda _: True,
                "query_types": _COUNT_MAP,
                "response_codes": _COUNT_MAP,
            }
            | dict.fromkeys(detections, lambda _: True),
        )

    def _tls(self, fields: dict) -> None:
        tls = self._object(fields, "tls_analysis")
        self._rows(tls, "certificates", _TLS_CERT, self.analysis_rows)
        self._rows(tls, "certificate_alerts", _TLS_ALERT, MAX_CERTIFICATE_ALERTS)
        summary = self._object(tls, "zeek_ssl_summary")
        self._rows(summary, "entries", _TLS_SSL, MAX_ZEEK_SSL_ENTRIES)
        self._fields(summary, {"total": _uint, "with_issues": _uint, "entries": lambda _: True})
        self._fields(
            tls,
            _group(_uint, "total_certificates unique_fingerprints self_signed expired not_yet_valid high_risk")
            | _group(_boolean, "skipped certificate_alerts_truncated timed_out tshark_scan_complete")
            | {"parse_failures": _uint}
            | {"alerts": _row(_group(_uint, "self_signed_count expired_count high_risk_count"))}
            | dict.fromkeys(("certificates", "certificate_alerts", "zeek_ssl_summary"), lambda _: True),
        )

    def _http_and_files(self, fields: dict) -> None:
        http = self._object(fields, "http_analysis")
        for key, check in _HTTP_FINDINGS.items():
            self._rows(http, key, check, MAX_HTTP_FINDINGS)
        self._rows(http, "caps", _HTTP_CAP, 16)
        self._fields(
            http,
            dict.fromkeys((*_HTTP_FINDINGS, "caps"), lambda _: True) | {"alerts": _COUNT_MAP, "truncated": _boolean},
        )
        notice = self._object(fields, "notice_analysis")
        for key, check in (("notices", _NOTICE), ("findings", _notice_finding)):
            self._rows(notice, key, check, self.analysis_rows)
        self._fields(notice, {"notices": lambda _: True, "findings": lambda _: True, "alerts": _COUNT_MAP})
        file_row = _row(
            _group(_SHORT, "fuid mime_type source")
            | _group(_array(_SHORT, self.analysis_rows), "fuids conn_uids tx_hosts rx_hosts")
            | _EVIDENCE
            | {
                "filename": _LONG,
                "md5": _hex(32, blank=True),
                "sha1": _hex(40, blank=True),
                "sha256": _hex(64, blank=True),
                "hash": lambda value: any(check(value) for check in _FILE_DIGESTS),
            },
            "hash",
        )
        self._rows(fields, "zeek_file_hashes", file_row, self.analysis_rows)

    def result(self, fields: dict) -> None:
        self._features(fields)
        self._dns(fields)
        self._tls(fields)
        self._http_and_files(fields)
        self._rows(fields, "beacon_df_records", _BEACON, 20)
        self._rows(fields, "carved_items", _CARVE, C.CARVE_MAX_FILES)
        if fields["attack_mapping"] is not None:
            attack = self._object(fields, "attack_mapping")
            self._rows(attack, "techniques", _TECHNIQUE, 256)
            self._fields(
                attack,
                _group(_SHORT, "attack_version kill_chain_phase overall_severity")
                | {"mapping_schema_version": _uint, "tactics_summary": _COUNT_MAP, "techniques": lambda _: True},
            )
        display = self._object(fields, "zeek_tables")
        for name in list(display):
            if name in C.ZEEK_LOG_NAMES:
                self._rows(display, name, _zeek_row, self.analysis_rows)
            else:
                del display[name]
                self.dropped += 1
        features = fields["features"]
        for key in DUPLICATE_FEATURES:
            if key in features or fields[key]:
                features[key] = fields[key]

    def ja3(self, ja3: dict) -> None:
        self._rows(ja3, "records", _JA3_RECORD, self.analysis_rows)
        summary = self._object(ja3, "summary")
        self._rows(summary, "malware_ja3", _JA3_MATCH, self.analysis_rows)
        self._fields(
            summary,
            _group(_uint, "total_tls_sessions unique_ja3 unknown_ja3")
            | {"malware_detected": _boolean, "malware_ja3": lambda _: True, "top_clients": _COUNT_MAP},
        )

    def yara(self, yara: dict) -> None:
        yara.setdefault("results", [])
        scan_fields = _row(_YARA_SCAN_FIELDS)
        self._rows(
            yara,
            "results",
            lambda row: (
                isinstance(row, dict) and scan_fields({key: value for key, value in row.items() if key != "matches"})
            ),
            C.CARVE_MAX_FILES,
        )
        for row in yara["results"]:
            row.setdefault("matches", [])
            self._rows(row, "matches", _YARA_MATCH, 10_000)
        self._fields(
            yara,
            _group(_uint, "scanned matched errors rule_count")
            | _group(_boolean, "yara_available truncated")
            | {
                "results": lambda _: True,
                "by_severity": _COUNT_MAP,
                "error": _LONG,
                "warnings": _array(_SHORT, 256),
                "rule_errors": _array(_SHORT, 256),
            },
        )


_FILE_DIGESTS = (_hex(32), _hex(40), _hex(64))


def _zeek_row(value: Any) -> bool:
    # Zeek log columns vary by installed packages. Their JSON/TSV previews
    # contain scalar fields or vectors of scalars, never nested objects.
    def scalar(item: Any) -> bool:
        return item is None or _boolean(item) or _number(item) or _LONG(item)

    return (
        isinstance(value, dict)
        and len(value) <= 256
        and all(
            _SHORT(key) and (scalar(item) or _array(scalar, C.MAX_FLOW_SAMPLES)(item)) for key, item in value.items()
        )
    )
