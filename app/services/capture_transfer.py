"""Bounded interchange between an offline parser and its trusted controller."""

from __future__ import annotations

import json
import re
import threading
import time
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path

from app import config as C
from app.contracts.analysis import Ja3Evidence
from app.contracts.perf import attach_perf
from app.pipeline.process_info import MAX_FLOW_PROCESSES, MAX_PROCESS_FRAMES
from app.pipeline.progress import Progress, ProgressEvent
from app.services.capture_schema import MAX_EVIDENCE_REFS, MAX_STRING, EvidenceValidator, _number
from app.services.job_container import read_job_result

# Every supported capture format has a per-packet record header of at least
# twelve bytes. The trusted snapshot size bounds an unlimited packet setting.
_MIN_PACKET_RECORD_BYTES = 12
MAX_DEPTH = 64
MAX_PROGRESS_BYTES = 12 * 1024


@dataclass(frozen=True)
class TransferLimits:
    """Trusted limits for the capture snapshot and its decoded evidence."""

    flow_rows: int
    analysis_rows: int
    samples_per_flow: int

    @classmethod
    def for_capture(cls, packet_limit: int | None, snapshot_bytes: int) -> TransferLimits:
        physical_limit = max(1, snapshot_bytes // _MIN_PACKET_RECORD_BYTES)
        requested = C.DEFAULT_PYSHARK_LIMIT if packet_limit is None else packet_limit
        flow_rows = min(requested, physical_limit) if requested > 0 else physical_limit
        return cls(flow_rows, C.ZEEK_ANALYSIS_MAX_ROWS or physical_limit, C.MAX_FLOW_SAMPLES)

    @property
    def max_bytes(self) -> int:
        # Raw input, its decoded text, and Python objects coexist during JSON
        # decoding. Leave most of the per-worker limit for these allocations.
        envelope = (
            self.flow_rows * (512 + 48 * min(3, self.samples_per_flow))
            + self.analysis_rows * 4096
            + C.CARVE_MAX_FILES * 8192
        )
        return min(envelope, C.WORKER_MEMORY_BUDGET_BYTES // 4)

    @property
    def max_records(self) -> int:
        # Per-row evidence lists, full analysis outputs, and Zeek previews.
        return (
            self.flow_rows * 3
            + self.analysis_rows * (len(C.ZEEK_LOG_NAMES) + 4 * (MAX_EVIDENCE_REFS + 1))
            + C.CARVE_MAX_FILES * 64
        )

    @property
    def max_tokens(self) -> int:
        return (
            (100 + 6 * min(3, self.samples_per_flow)) * self.flow_rows
            + (256 + 128 * MAX_EVIDENCE_REFS) * self.analysis_rows
            + 1024 * C.CARVE_MAX_FILES
        )

    @property
    def max_decode_bytes(self) -> int:
        # Reserve 40% of the worker budget for the interpreter, scoring, and
        # persistence after decoding. The same cap covers split checkpoints.
        return C.WORKER_MEMORY_BUDGET_BYTES * 3 // 5


DEFAULT_LIMITS = TransferLimits(
    C.DEFAULT_PYSHARK_LIMIT, C.ZEEK_ANALYSIS_MAX_ROWS or C.DEFAULT_PYSHARK_LIMIT, C.MAX_FLOW_SAMPLES
)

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
    **{key: 256 for key in RESULT_STRINGS},
}


@dataclass
class _Collection:
    opener: int
    name: str | None
    limit: int
    entries: int = 0
    pending_key: str | None = None


def preflight_result(raw: bytes, limits: TransferLimits = DEFAULT_LIMITS, *, retained_bytes: int = 0) -> int:
    """Bound the object count and literal sizes before allocating any JSON objects."""
    if not raw.startswith(b"{") or len(raw) > limits.max_bytes:
        raise ValueError("Invalid parser result encoding or size")
    records = tokens = offset = previous = 0
    # Account for the raw bytes, the decoder's temporary Unicode text, and
    # estimated container/slot/scalar allocation before materializing objects.
    # The conservative four-byte Unicode case also covers UTF-8 astral text.
    memory = len(raw) * (2 if raw.isascii() else 5)
    max_records = limits.max_records
    max_tokens = limits.max_tokens
    max_memory = limits.max_decode_bytes - retained_bytes
    section_limits = _ARRAY_LIMITS | {
        "flows": limits.flow_rows,
        "processes": MAX_FLOW_PROCESSES,
        "single_frames": MAX_PROCESS_FRAMES,
        "pkt_times": limits.samples_per_flow,
        "pkt_lens": limits.samples_per_flow,
        "frames": limits.samples_per_flow,
        "zeek_file_hashes": limits.analysis_rows,
        "notices": limits.analysis_rows,
        "findings": limits.analysis_rows,
        "malware_ja3": limits.analysis_rows,
    }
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
        if tokens > max_tokens:
            raise ValueError("Parser result exceeds the token limit")
        if kind == "string":
            # The decoder interns/reuses mapping keys. Include key text size
            # and a slot charge, but reserve the full scalar cost for values.
            is_key = stack and stack[-1].opener == ord("{") and previous in (ord("{"), ord(","))
            memory += 40 + size if is_key else 64 + size * (1 if token[0].isascii() else 4)
        elif kind == "number":
            memory += 40
        elif kind == "syntax" and first in (ord("{"), ord("[")):
            memory += 72
        else:
            memory += 8
        if memory > max_memory:
            raise ValueError("Parser result exceeds the decoded memory budget")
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
            limit = section_limits.get(name, max_records)
            if parent is not None and (parent.name == "zeek_tables" or (parent.name == "ja3" and name == "records")):
                limit = limits.analysis_rows
            elif parent is not None and parent.name == "yara" and name == "results":
                limit = C.CARVE_MAX_FILES
            stack.append(_Collection(first, name, limit))
            records += first == ord("{")
            if len(stack) > MAX_DEPTH or records > max_records:
                raise ValueError("Parser result exceeds the nesting or record limit")
        elif kind == "syntax" and first in (ord("}"), ord("]")):
            matching = ord("{") if first == ord("}") else ord("[")
            if not stack or stack.pop().opener != matching:
                raise ValueError("Invalid parser JSON nesting")
        previous = first
    if stack:
        raise ValueError("Incomplete parser JSON nesting")
    return memory


def _records(value: object, limit: int) -> bool:
    return isinstance(value, list) and len(value) <= limit and all(isinstance(item, dict) for item in value)


def valid_packet_count(value: object) -> bool:
    """Counts are stored as nonnegative SQLite INTEGERs."""
    return type(value) is int and 0 <= value < 2**63


def decode_result(raw: bytes, *, limits: TransferLimits = DEFAULT_LIMITS) -> tuple[dict, Ja3Evidence, dict | None]:
    """Check the budget before JSON decode, then recover the valid detector rows."""
    result, _ = decode_checkpoint(raw, limits=limits)
    return result


def decode_checkpoint(
    raw: bytes, *, limits: TransferLimits, retained_bytes: int = 0
) -> tuple[tuple[dict, Ja3Evidence, dict | None], int]:
    """Decode one candidate with a budget shared by split parse checkpoints."""
    size = preflight_result(raw, limits, retained_bytes=retained_bytes)
    data = json.loads(raw)
    if (
        not isinstance(data, dict)
        or data.keys() != {"schema_version", "kind", "result", "ja3", "yara", "perf"}
        or type(data["schema_version"]) is not int
        or data["schema_version"] != 1
        or data["kind"] != "analysis"
    ):
        raise ValueError("Invalid parser result envelope")
    return validate_evidence(data["result"], data["ja3"], data["yara"], data["perf"], limits), size


def validate_evidence(fields, ja3, yara, perf, limits: TransferLimits, *, check_ja3_summary=False):
    """Validate both parser protocols before any evidence reaches finalization."""
    if (
        not isinstance(fields, dict)
        or fields.keys() != RESULT_FIELDS
        or not valid_packet_count(fields["packet_count"])
        or not _number(fields["duration_seconds"])
        or fields["duration_seconds"] < 0
        or any(
            not isinstance(fields[key], list)
            or len(fields[key]) > 256
            or any(not isinstance(item, str) or len(item) > 256 for item in fields[key])
            for key in RESULT_STRINGS
        )
    ):
        raise ValueError("Invalid parser result fields")

    validator = EvidenceValidator(limits.flow_rows, limits.analysis_rows)
    validator.result(fields)
    if (
        not isinstance(ja3, dict)
        or ja3.keys() != {"records", "summary", "coverage"}
        or ja3["coverage"] not in ("complete", "not_run", "unavailable")
    ):
        ja3 = {"records": [], "summary": {}, "coverage": "unavailable"}
        validator.dropped += 1
    else:
        before = validator.dropped
        validator.ja3(ja3)
        if validator.dropped > before:
            ja3["coverage"] = "unavailable"
            if check_ja3_summary:
                ja3["summary"] = {}  # The worker summary described rows that failed validation.
        elif check_ja3_summary:
            _check_worker_ja3_summary(ja3)

    if isinstance(yara, dict):
        validator.yara(yara)
    elif yara is not None:
        yara = None
        validator.dropped += 1

    warnings = fields["warnings"]
    warnings[:] = [warning for warning in warnings if not warning.startswith("parser_invalid_rows_dropped:")]
    warn_dropped_rows(warnings, validator.dropped)
    metrics = {}
    attach_perf(metrics, perf)
    fields["capture_metrics"] = metrics or None
    return fields, Ja3Evidence(**ja3), yara


def _check_worker_ja3_summary(ja3):
    records, summary, coverage = ja3["records"], ja3["summary"], ja3["coverage"]
    if coverage == "not_run" and (records or summary):
        raise ValueError("JA3 evidence cannot exist for a stage that did not run")
    if coverage == "unavailable" and not records and summary:
        raise ValueError("Unavailable JA3 summary has no records")
    if coverage == "complete" or records:
        if not {"total_tls_sessions", "unique_ja3", "malware_detected"} <= summary.keys():
            raise ValueError("incomplete JA3 summary")
        if summary["total_tls_sessions"] != len(records):
            raise ValueError("JA3 summary does not cover every record")


def restore_yara_paths(yara: dict | None, items: list[dict]) -> dict | None:
    if yara is None:
        return None
    paths = {item["sha256"]: item["path"] for item in items}
    for row in yara["results"]:
        row["file_path"] = paths.get(row.get("file_hash"), "")
        for match in row["matches"]:
            match["file_path"] = paths.get(match.get("file_hash"), "")
    return yara


def warn_dropped_rows(warnings: list[str], count: int) -> None:
    if count:
        for index, warning in enumerate(warnings):
            if warning.startswith("parser_invalid_rows_dropped:"):
                count += int(warning.split(":", 1)[1])
                warnings[index] = f"parser_invalid_rows_dropped:{count}"
                return
        warnings.append(f"parser_invalid_rows_dropped:{count}")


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
            # Progress is best effort. Evidence publication is checked separately.
            with suppress(OSError):
                publish(self._output, "progress.json", json.dumps(list(self._events.values())).encode())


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
