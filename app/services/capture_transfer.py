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

MAX_CAPTURE_RESULT = 96 * 1024**2
MAX_RECORDS = 300_000
MAX_TOKENS = 6_000_000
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
    "carved_items": C.CARVE_MAX_FILES,
    "matches": 10_000,
    "pkt_times": C.MAX_FLOW_SAMPLES,
    "pkt_lens": C.MAX_FLOW_SAMPLES,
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
    return all(isinstance(flow.get(key), str) for key in ("src", "dst", "sport", "dport", "proto")) and all(
        type(flow.get(key)) is int and flow[key] >= 0 for key in ("count", "bytes")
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
        or type(fields["packet_count"]) is not int
        or fields["packet_count"] < 0
        or type(fields["duration_seconds"]) not in (int, float)
        or not math.isfinite(fields["duration_seconds"])
        or fields["duration_seconds"] < 0
        or (fields["attack_mapping"] is not None and not isinstance(fields["attack_mapping"], dict))
        or any(not isinstance(fields[key], dict) for key in RESULT_OBJECTS)
        or any(not _records(fields[key]) for key in RESULT_RECORDS)
        or any(
            not isinstance(fields[key], list)
            or len(fields[key]) > 256
            or any(not isinstance(item, str) or len(item) > 256 for item in fields[key])
            for key in RESULT_STRINGS
        )
    ):
        raise ValueError("Invalid parser result fields")
    features = fields["features"]
    flows = features.get("flows", [])
    if (
        not _records(flows)
        or not all(_flow_record(flow) for flow in flows)
        or not isinstance(features.get("artifacts", {}), dict)
        or len(fields["zeek_tables"]) > 32
        or any(not _records(rows, C.ZEEK_DISPLAY_ROWS) for rows in fields["zeek_tables"].values())
    ):
        raise ValueError("Invalid parser feature records")
    if (
        not isinstance(ja3, dict)
        or ja3.keys() != {"records", "summary", "coverage"}
        or not _records(ja3["records"])
        or not isinstance(ja3["summary"], dict)
        or ja3["coverage"] not in ("complete", "not_run", "unavailable")
    ):
        raise ValueError("Invalid parser JA3 evidence")
    if yara is not None and (
        not isinstance(yara, dict)
        or not _records(yara.get("results"), 1_000)
        or any(not _records(row.get("matches"), 10_000) for row in yara["results"])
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
