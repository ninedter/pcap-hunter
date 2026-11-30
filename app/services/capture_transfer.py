"""Bounded interchange between an offline parser and its trusted controller."""

from __future__ import annotations

import json
import math
import re
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from app import config as C
from app.contracts.analysis import Ja3Evidence
from app.contracts.perf import attach_perf
from app.pipeline.progress import Progress, ProgressEvent
from app.services.job_container import read_job_result

# Budget for every packet becoming a distinct flow, two endpoint artifacts per
# packet, and Zeek display/analysis rows. The extra 25% covers wire overhead
# and allows modestly larger custom runs without trusting the job's limit.
_FLOW_ROWS = C.DEFAULT_PYSHARK_LIMIT * 5 // 4
_ZEEK_TABLES = 32
_DISPLAY_ROWS = _ZEEK_TABLES * C.ZEEK_DISPLAY_ROWS
_ANALYSIS_ROWS = max(C.ZEEK_ANALYSIS_MAX_ROWS, C.DEFAULT_PYSHARK_LIMIT) * 5 // 4
_ARTIFACT_ROWS = 2 * _FLOW_ROWS + _ANALYSIS_ROWS
MAX_CAPTURE_RESULT = _FLOW_ROWS * 448 + _ARTIFACT_ROWS * 64 + _DISPLAY_ROWS * 512 + _ANALYSIS_ROWS * 256
MAX_CAPTURE_RESULT += C.CARVE_MAX_FILES * 4096
MAX_RECORDS = _FLOW_ROWS + _DISPLAY_ROWS + 3 * _ANALYSIS_ROWS + 64 * C.CARVE_MAX_FILES
MAX_TOKENS = 100 * _FLOW_ROWS + 8 * _ARTIFACT_ROWS + 80 * _DISPLAY_ROWS + 112 * _ANALYSIS_ROWS
MAX_STRING = 64 * 1024
MAX_DEPTH = 64
MAX_PROGRESS_BYTES = 12 * 1024

RESULT_OBJECTS = {
    "dns_analysis",
    "tls_analysis",
    "http_analysis",
    "notice_analysis",
    "features",
    "zeek_tables",
}
RESULT_RECORDS = {"beacon_df_records", "carved_items", "zeek_file_hashes"}
RESULT_STRINGS = {"stages_run", "warnings", "mitre_techniques"}
RESULT_FIELDS = (
    RESULT_OBJECTS | RESULT_RECORDS | RESULT_STRINGS | {"packet_count", "duration_seconds", "attack_mapping"}
)
STAGES = frozenset(
    {
        "Packet counting (tshark)",
        "Parsing Packets",
        "Zeek processing",
        "DNS Analysis",
        "TLS Certificate Analysis",
        "Beaconing ranking",
        "HTTP carving (tshark)",
        "YARA Scanning",
    }
)
_TOKEN = re.compile(
    rb'(?P<string>"(?:[^"\\\x00-\x1f]|\\.)*")|(?P<number>-?[0-9][0-9.eE+\-]*)|'
    rb"(?P<literal>true|false|null)|(?P<space>[ \r\n\t]+)|(?P<syntax>[{}\[\],:])"
)
_ARRAY_LIMITS = {
    "flows": _FLOW_ROWS,
    "carved_items": C.CARVE_MAX_FILES,
    "matches": 10_000,
    "pkt_times": C.MAX_FLOW_SAMPLES,
    "pkt_lens": C.MAX_FLOW_SAMPLES,
    "frames": C.MAX_FLOW_SAMPLES,
    **{key: 256 for key in RESULT_STRINGS},
}


@dataclass
class _Collection:
    opener: int
    name: str | None
    limit: int = MAX_RECORDS
    entries: int = 0
    pending_key: str | None = None


def preflight_result(raw: bytes) -> None:
    """Bound the object count and literal sizes before allocating any JSON objects."""
    if not raw.startswith(b"{") or len(raw) > MAX_CAPTURE_RESULT:
        raise ValueError("Invalid parser result encoding or size")
    records = tokens = offset = previous = 0
    stack: list[_Collection] = []
    while offset < len(raw):
        # Bound a string match itself, including the regex engine's scratch.
        end = min(len(raw), offset + MAX_STRING + 2) if raw[offset] == ord('"') else len(raw)
        token = _TOKEN.match(raw, offset, end)
        if token is None:
            raise ValueError("Invalid or oversized parser JSON token")
        begin = offset
        size = token.end() - begin
        first = raw[begin]
        offset = token.end()
        kind = token.lastgroup
        if kind == "space":
            continue
        tokens += 1
        if tokens > MAX_TOKENS:
            raise ValueError("Parser result exceeds the token limit")
        if kind == "number" and size > 128:
            raise ValueError("Oversized parser JSON number")
        parent = stack[-1] if stack else None
        if parent is not None and parent.opener == ord("["):
            if previous in (ord("["), ord(",")) and first != ord("]"):
                parent.entries += 1
                if parent.entries > parent.limit:
                    raise ValueError("Parser result exceeds the section record limit")
        elif parent is not None and kind == "string" and previous in (ord("{"), ord(",")):
            # Decode a bounded key for quota selection, including escaped keys.
            parent.pending_key = json.decoder.scanstring(raw[begin:offset].decode(), 1)[0] if size <= 128 else None
        if kind == "syntax" and first in (ord("{"), ord("[")):
            name = parent.pending_key if parent is not None and parent.opener == ord("{") else None
            limit = _ARRAY_LIMITS.get(name, MAX_RECORDS)
            if parent is not None and parent.name == "zeek_tables":
                limit = C.ZEEK_DISPLAY_ROWS
            elif parent is not None and parent.name == "yara" and name == "results":
                limit = C.CARVE_MAX_FILES
            stack.append(_Collection(first, name, limit))
            records += first == ord("{")
            if len(stack) > MAX_DEPTH or records > MAX_RECORDS:
                raise ValueError("Parser result exceeds the nesting or record limit")
        elif kind == "syntax" and first in (ord("}"), ord("]")):
            matching = ord("{") if first == ord("}") else ord("[")
            if not stack or stack.pop().opener != matching:
                raise ValueError("Invalid parser JSON nesting")
        previous = first
    if stack:
        raise ValueError("Incomplete parser JSON nesting")


def _records(value: object, limit: int = MAX_RECORDS) -> bool:
    return isinstance(value, list) and len(value) <= limit and all(isinstance(item, dict) for item in value)


def _flow_record(flow: dict) -> bool:
    if not all(_text(flow.get(key), 256) for key in ("src", "dst", "sport", "dport", "proto")) or not all(
        _unsigned(flow.get(key)) for key in ("count", "bytes")
    ):
        return False
    times, lengths, frames = (flow.get(key, []) for key in ("pkt_times", "pkt_lens", "frames"))
    limit = min(flow["count"], C.MAX_FLOW_SAMPLES)
    return (
        isinstance(times, list)
        and isinstance(lengths, list)
        and isinstance(frames, list)
        and len(times) == len(lengths) <= limit
        and len(frames) <= limit
        and all(_number(value) for value in times)
        and all(_unsigned(value) for value in lengths)
        and all(_unsigned(value) and value > 0 for value in frames)
        and all(flow.get(key) is None or _number(flow[key]) for key in ("first_ts", "last_ts"))
        and all(flow.get(key) is None or _unsigned(flow[key]) for key in ("frame_min", "frame_max"))
        and all(flow.get(key) is None or _text(flow[key], 256) for key in ("mac_src", "mac_dst", "conn_uid"))
        and flow.get("transport") in (None, "", "tcp", "udp")
    )


def _unsigned(value: object) -> bool:
    return type(value) is int and 0 <= value < 2**64


def _number(value: object) -> bool:
    return type(value) in (float, int) and math.isfinite(value)


def _text(value: object, limit: int = MAX_STRING) -> bool:
    return isinstance(value, str) and len(value) <= limit


def _strings(value: object, limit: int, width: int = MAX_STRING) -> bool:
    return isinstance(value, list) and len(value) <= limit and all(_text(item, width) for item in value)


def _features(features: dict) -> bool:
    flows = features.get("flows", [])
    artifacts = features.get("artifacts", {})
    stats = features.get("parse_stats", {})
    coverage = features.get("coverage", {})
    if (
        not _records(flows, _FLOW_ROWS)
        or not all(_flow_record(flow) for flow in flows)
        or sum(max(len(flow.get("pkt_times", [])), len(flow.get("frames", []))) for flow in flows) > _FLOW_ROWS
        or not isinstance(artifacts, dict)
        or artifacts.keys() - {"ips", "domains", "urls", "hashes", "ja3", "macs"}
        or any(not _strings(rows, _ARTIFACT_ROWS) for rows in artifacts.values())
        or not isinstance(stats, dict)
        or any(key in stats and not _unsigned(stats[key]) for key in ("lines_read", "skipped_lines"))
        or (stats.get("packet_limit") is not None and not _unsigned(stats["packet_limit"]))
        or (stats.get("error") is not None and not _text(stats["error"]))
        or any(type(stats.get(key, False)) is not bool for key in ("limit_reached", "timed_out", "scan_complete"))
        or not isinstance(coverage, dict)
        or not isinstance(coverage.get("zeek", {}), dict)
    ):
        return False
    zeek_coverage = coverage.get("zeek", {})
    return len(zeek_coverage) <= _ZEEK_TABLES and all(
        isinstance(row, dict)
        and all(
            _unsigned(row.get(key, 0))
            for key in ("total_rows", "loaded_rows", "analyzed_rows", "displayed_rows", "bad_lines")
        )
        and all(type(row.get(key, False)) is bool for key in ("analysis_truncated", "display_truncated"))
        for row in zeek_coverage.values()
    )


def _section(fields: dict, lists: dict[str, int], objects: tuple[str, ...] = ()) -> bool:
    return all(_records(fields.get(key, []), cap) for key, cap in lists.items()) and all(
        isinstance(fields.get(key, {}), dict) for key in objects
    )


def _analysis_sections(fields: dict) -> bool:
    dns = fields["dns_analysis"]
    tls = fields["tls_analysis"]
    return (
        _section(
            dns,
            dict.fromkeys(("dga_detections", "tunneling_detections", "fast_flux_detections", "top_queried"), 256)
            | {"query_velocity": _ANALYSIS_ROWS},
            ("alerts", "nxdomain_analysis", "query_types", "response_codes"),
        )
        and _strings(dns.get("high_risk_domains", []), 2 * _ANALYSIS_ROWS)
        and _section(tls, {"certificates": 256, "certificate_alerts": _DISPLAY_ROWS}, ("alerts", "zeek_ssl_summary"))
        and _section(tls.get("zeek_ssl_summary", {}), {"entries": C.ZEEK_DISPLAY_ROWS})
        and _section(
            fields["http_analysis"],
            dict.fromkeys(("ip_literal_hosts", "suspicious_user_agents", "periodic_posts", "basic_auth", "caps"), 256),
            ("alerts",),
        )
        and _section(fields["notice_analysis"], {"notices": C.ZEEK_DISPLAY_ROWS, "findings": C.ZEEK_DISPLAY_ROWS})
    )


def _yara_match(match: dict) -> bool:
    return (
        _text(match.get("rule_name"), 256)
        and _strings(match.get("rule_tags", []), 256, 256)
        and _text(match.get("file_hash", ""), 64)
        and isinstance(match.get("meta", {}), dict)
        and all(type(value) in (bool, int, str) for value in match.get("meta", {}).values())
        and _records(match.get("strings", []), 10)
        and all(
            _unsigned(item.get("offset")) and _text(item.get("identifier"), 256) and _text(item.get("data"))
            for item in match.get("strings", [])
        )
    )


def _finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("Invalid parser JSON number")
    return parsed


def decode_result(raw: bytes) -> tuple[dict, Ja3Evidence, dict | None]:
    """Validate the isolated result envelope and record collections."""
    preflight_result(raw)
    data = json.loads(raw, parse_float=_finite_float)
    if (
        not isinstance(data, dict)
        or data.keys() != {"schema_version", "kind", "result", "ja3", "yara", "perf"}
        or type(data["schema_version"]) is not int
        or data["schema_version"] != 1
        or data["kind"] != "analysis"
    ):
        raise ValueError("Invalid parser result envelope")
    fields, ja3, yara = data["result"], data["ja3"], data["yara"]
    if (
        not isinstance(fields, dict)
        or fields.keys() != RESULT_FIELDS
        or not _unsigned(fields["packet_count"])
        or not _number(fields["duration_seconds"])
        or fields["duration_seconds"] < 0
        or (fields["attack_mapping"] is not None and not isinstance(fields["attack_mapping"], dict))
        or any(not isinstance(fields[key], dict) for key in RESULT_OBJECTS)
        or not _records(fields["beacon_df_records"], 256)
        or not _records(fields["zeek_file_hashes"], C.ZEEK_DISPLAY_ROWS)
        or not _records(fields["carved_items"], C.CARVE_MAX_FILES)
        or any(not _strings(fields[key], 256, 256) for key in RESULT_STRINGS)
    ):
        raise ValueError("Invalid parser result fields")
    if (
        not _features(fields["features"])
        or len(fields["zeek_tables"]) > _ZEEK_TABLES
        or any(not _records(rows, C.ZEEK_DISPLAY_ROWS) for rows in fields["zeek_tables"].values())
    ):
        raise ValueError("Invalid parser feature records")
    if not _analysis_sections(fields) or any(
        not isinstance(item.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
        for item in fields["carved_items"]
    ):
        raise ValueError("Invalid parser analysis evidence")
    if (
        not isinstance(ja3, dict)
        or ja3.keys() != {"records", "summary", "coverage"}
        or not _records(ja3["records"], _ANALYSIS_ROWS)
        or any(not _text(row.get("ja3", ""), 256) or not _text(row.get("ja3s", ""), 256) for row in ja3["records"])
        or not isinstance(ja3["summary"], dict)
        or not _section(ja3["summary"], {"malware_ja3": _ANALYSIS_ROWS}, ("top_clients",))
        or ja3["coverage"] not in ("complete", "not_run", "unavailable")
    ):
        raise ValueError("Invalid parser JA3 evidence")
    if yara is not None and (
        not isinstance(yara, dict)
        or not _records(yara.get("results"), C.CARVE_MAX_FILES)
        or any(
            not _text(row.get("file_hash", ""), 64)
            or not _records(row.get("matches"), 10_000)
            or not all(_yara_match(match) for match in row["matches"])
            for row in yara["results"]
        )
    ):
        raise ValueError("Invalid parser YARA evidence")
    metrics = {}
    attach_perf(metrics, data["perf"])
    fields["capture_metrics"] = metrics or None
    return fields, Ja3Evidence(**ja3), yara


def publish(output: Path, name: str, raw: bytes) -> None:
    temporary = output / (name + ".partial")
    temporary.write_bytes(raw)
    temporary.replace(output / name)


class ParserProgressWriter:
    """Publish a small atomic summary of the latest event for each parser stage."""

    def __init__(self, output: Path) -> None:
        self._output = output
        self._events: dict[str, dict] = {}
        self._sequence = 0
        self._next_update = 0.0
        self._lock = threading.Lock()

    def __call__(self, event: ProgressEvent) -> None:
        if event.title not in STAGES:
            return
        with self._lock:
            now = time.monotonic()
            if event.kind == "phase_set" and now < self._next_update:
                return
            self._next_update = now + 0.25
            self._sequence += 1
            self._events.pop(event.title, None)
            self._events[event.title] = asdict(event) | {"sequence": self._sequence, "message": event.message[:160]}
            try:
                publish(self._output, "progress.json", json.dumps(list(self._events.values())).encode())
            except OSError:
                pass  # Progress is best effort. Evidence publication is checked separately.


class ParserProgressReader:
    """Forward valid stage snapshots without letting progress failure abort evidence."""

    def __init__(self, progress: Progress) -> None:
        self._progress = progress
        self._phases = {}
        self._seen = {}
        self._finished = set()

    @property
    def reported(self) -> bool:
        return bool(self._seen)

    def poll(self, output: Path) -> None:
        try:
            raw = read_job_result(output / "progress.json", MAX_PROGRESS_BYTES)
            events = json.loads(raw) if raw else []
        except (OSError, ValueError, RecursionError):
            return
        if not _records(events, len(STAGES)):
            return
        for event in events:
            stage, kind, sequence = event.get("title"), event.get("kind"), event.get("sequence")
            percent, message = event.get("percent"), event.get("message")
            if (
                not isinstance(stage, str)
                or stage not in STAGES
                or stage in self._finished
                or kind not in ("phase_start", "phase_set", "phase_done")
                or type(sequence) is not int
                or not self._seen.get(stage, 0) < sequence <= 10**9
                or type(percent) is not int
                or not 0 <= percent <= 100
                or not isinstance(message, str)
                or len(message) > 160
                or (message and not message.isprintable())
            ):
                continue
            self._seen[stage] = sequence
            if stage not in self._phases:
                self._phases[stage] = self._progress.start_phase(stage)
            phase = self._phases[stage]
            if kind == "phase_done":
                phase.done(message)
                self._finished.add(stage)
            elif kind == "phase_set":
                phase.set(percent, message)
