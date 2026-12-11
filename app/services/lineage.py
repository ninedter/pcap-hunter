"""Copy-ready packet lineage and bounded supporting-capture export.

Filters are built only from validated fields. The capture path is the stored
analysis path, never a path or display filter supplied by the caller.
"""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import threading
import zipfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Any, BinaryIO, Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, field_validator

from app import config as C
from app.contracts.blobs import decode_blob
from app.contracts.findings import EvidenceRef
from app.security.parser_exec import parser_command
from app.services.paths import DataPaths
from app.utils.common import find_bin

logger = logging.getLogger(__name__)

MAX_EXPORT_PACKETS = 10_000
MAX_EXPORT_BYTES = 32 * 1024 * 1024
# None scans the whole capture. A positive value is an input-packet scan limit,
# reported separately from the matched-output cap above.
MAX_EXPORT_SCAN_PACKETS: int | None = None
MAX_FILTER_CHARS = 64 * 1024
_EXPORT_PARSER_TIMEOUT = 120
_MAX_FRAME = 2**32 - 1
_TIME_QUANTUM = Decimal("0.000001")
_PCAPNG_PACKET_TYPES = {0x00000002, 0x00000003, 0x00000006}
_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}
_EVIDENCE_CAP = 20
_UID_RE = re.compile(r"^[A-Za-z0-9]{1,20}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CAPTURE_SUFFIXES = {".pcap", ".pcapng", ".cap"}
_DISPLAY_LOGS = {
    "http.log": ("http", "zeek.http"),
    "notice.log": ("notice", "zeek.notice"),
    "files.log": ("files", "zeek.files"),
}
_ZEEK_CUT_FIELDS = {
    "conn.log": "uid id.orig_h id.orig_p id.resp_h id.resp_p proto ts duration",
    "dns.log": "uid id.orig_h id.resp_h query qtype_name rcode_name ts",
    "http.log": "uid id.orig_h id.resp_h method host uri status_code ts",
    "ssl.log": "uid id.orig_h id.resp_h server_name version ts",
    "notice.log": "uid id.orig_h id.resp_h note msg ts",
    "files.log": "fuid conn_uids uid tx_hosts rx_hosts id.orig_h id.resp_h mime_type filename ts",
}


class LineageError(Exception):
    """A lineage request that must not reach tshark."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail)


class LineageQuery(BaseModel):
    """Validated fields a copy-ready filter may use. Free text is rejected."""

    model_config = ConfigDict(extra="forbid")

    src: str | None = None
    dst: str | None = None
    sport: int | None = None
    dport: int | None = None
    proto: Literal["tcp", "udp"] | None = None
    t0: float | None = None
    t1: float | None = None
    frames: list[int] | None = None
    uid: str | None = None
    log: Literal["conn.log", "dns.log", "http.log", "ssl.log", "files.log", "notice.log"] | None = None

    @field_validator("sport", "dport", "t0", "t1", mode="before")
    @classmethod
    def _reject_bool_numbers(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("boolean is not a number")
        return value

    @field_validator("frames", mode="before")
    @classmethod
    def _reject_bool_frames(cls, value: Any) -> Any:
        if isinstance(value, list) and any(isinstance(item, bool) for item in value):
            raise ValueError("boolean is not a frame")
        return value

    @field_validator("sport", "dport")
    @classmethod
    def _port_range(cls, value: int | None) -> int | None:
        if value is not None and not 0 <= value <= 65535:
            raise ValueError("port out of range")
        return value

    @field_validator("frames")
    @classmethod
    def _frame_values(cls, value: list[int] | None) -> list[int] | None:
        if value is None:
            return None
        if (
            any(type(frame) is not int or not 1 <= frame <= _MAX_FRAME for frame in value)
            or len(value) > MAX_EXPORT_PACKETS
        ):
            raise ValueError("invalid frame list")
        return value


class LineageFilterResponse(BaseModel):
    """Copy-ready commands. ``filter`` is omitted when only a Zeek uid is known."""

    model_config = ConfigDict(extra="forbid")

    filter: str | None = None
    tshark: str | None = None
    jq: str | None = None
    zeek_cut: str | None = None


def flow_lineage_payload(flow: dict[str, Any]) -> dict[str, Any] | None:
    """Keep only the packet lineage stored alongside the flow's stable fields."""
    cap = max(0, C.MAX_FLOW_SAMPLES)
    raw = flow.get("frames")
    frames = list(dict.fromkeys(frame for frame in raw if _valid_frame(frame))) if isinstance(raw, list) else []
    stored = frames[:cap]
    minimum = flow.get("frame_min")
    maximum = flow.get("frame_max")
    uid = clean_uid(flow.get("uid"))
    transport = _transport(flow.get("transport")) or None
    if not (transport or uid or stored or _valid_frame(minimum) or _valid_frame(maximum)):
        return None
    count = flow.get("count")
    return {
        "transport": transport,
        "uid": uid,
        "frames": stored,
        "frame_min": minimum if _valid_frame(minimum) else None,
        "frame_max": maximum if _valid_frame(maximum) else None,
        "frames_sampled": bool(stored)
        and (
            len(frames) > len(stored)
            or (type(count) is int and count > len(stored))
            or (_valid_frame(maximum) and maximum not in stored)
            or (_valid_frame(minimum) and minimum not in stored)
        ),
        "frames_cap": cap or None,
    }


def _valid_frame(value: Any) -> bool:
    return type(value) is int and 1 <= value <= _MAX_FRAME


def read_flow_lineage(value: Any) -> dict[str, Any] | None:
    """Decode a saved flow sidecar. Legacy rows omit the sidecar entirely."""
    if not isinstance(value, dict) or value.get("kind") != "flow_lineage":
        return None
    try:
        data = decode_blob("flow_lineage", json.dumps(value))
    except ValueError:
        logger.warning("Could not decode saved flow lineage", exc_info=True)
        return None
    return {"schema_version": 1, **data} if isinstance(data, dict) else None


def clean_uid(value: Any) -> str | None:
    """Return a Zeek uid, or None when the value is missing or not a token."""
    if value is None or isinstance(value, (bool, float)):
        return None
    text = str(value).strip()
    if not _UID_RE.fullmatch(text):
        return None
    return text


def _float_or_none(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        return number if math.isfinite(number) else None
    text = str(value).strip()
    if not text or text in {"-", "nan", "None"}:
        return None
    try:
        number = float(text)
    except ValueError:
        return None
    return number if math.isfinite(number) else None


def _port_text(value: Any) -> str | None:
    """TCP/UDP port, or None. Unicode digits are rejected before ``int``."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return None
        value = int(value)
    text = str(value).strip()
    if text.endswith(".0"):
        text = text[:-2]
    if not text.isascii() or not text.isdigit():
        return None
    try:
        number = int(text)
    except ValueError:
        return None
    if not 0 <= number <= 65535:
        return None
    return str(number)


def _transport(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if text in {"tcp", "udp"} else ""


def _normal_host(value: Any) -> str | None:
    host = _host(value)
    if host is None:
        return None
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return host
    return address.compressed


def _host(value: Any) -> str | None:
    if isinstance(value, list):
        for item in value:
            host = _host(item)
            if host:
                return host
        return None
    if value is None or isinstance(value, (bool, float)):
        return None
    text = str(value).strip()
    if text in {"", "-", "nan", "None"}:
        return None
    return text


def _conn_uids(value: Any) -> Iterable[str]:
    """Read a Zeek connection UID vector from JSON or TSV."""
    if isinstance(value, str):
        value = value.strip("[]").split(",")
    if isinstance(value, (list, tuple)):
        for part in value:
            if uid := clean_uid(part):
                yield uid


def _flow_frames(flow: dict[str, Any]) -> list[int]:
    raw = flow.get("frames")
    frames = [frame for frame in raw if _valid_frame(frame)] if isinstance(raw, list) else []
    if frames:
        return frames
    frame_min = flow.get("frame_min")
    frame_max = flow.get("frame_max")
    if _valid_frame(frame_min):
        if _valid_frame(frame_max) and frame_max > frame_min:
            return [frame_min, frame_max]
        return [frame_min]
    return []


ConnIndex = dict[tuple[str, str, str, str, str], list[tuple[float, float, str]]]


def _conn_bounds(row: dict[str, Any]) -> tuple[float, float] | None:
    start = _float_or_none(row.get("ts"))
    if start is None:
        return None
    raw_duration = row.get("duration")
    if raw_duration in (None, "", "-") or (isinstance(raw_duration, float) and math.isnan(raw_duration)):
        return start, start
    duration = _float_or_none(raw_duration)
    if duration is None or duration < 0 or not math.isfinite(end := start + duration):
        return None
    return start, end


def _index_conn_row(index: ConnIndex, row: Any) -> None:
    if not isinstance(row, dict):
        return
    uid = clean_uid(row.get("uid"))
    src = _normal_host(row.get("id.orig_h"))
    dst = _normal_host(row.get("id.resp_h"))
    sport = _port_text(row.get("id.orig_p"))
    dport = _port_text(row.get("id.resp_p"))
    transport = _transport(row.get("proto"))
    if not uid or not src or not dst or sport is None or dport is None or not transport:
        return
    if bounds := _conn_bounds(row):
        index.setdefault((src, sport, dst, dport, transport), []).append((*bounds, uid))


def attach_conn_uids(flows: list[dict[str, Any]], conn_log_path: str | None) -> None:
    """Stamp a conn uid onto a flow only when one connection supports it.

    ``conn.log`` is read here, up to ``ZEEK_ANALYSIS_MAX_ROWS``, because the
    runner's display load of that log is capped at ``ZEEK_DISPLAY_ROWS`` and
    must stay that way. A row that cannot be parsed is skipped. If the log
    cannot be loaded, flows still keep frame evidence. Several overlapping
    connections omit the uid rather than attributing every flow to the first.
    """
    if not flows:
        return
    index: ConnIndex = {}
    if conn_log_path:
        try:
            from app.pipeline.zeek import load_zeek_any

            cap = C.ZEEK_ANALYSIS_MAX_ROWS if C.ZEEK_ANALYSIS_MAX_ROWS > 0 else None
            frame = load_zeek_any(conn_log_path, max_rows=cap)
        except Exception:
            logger.warning("conn log unreadable; keeping frame-only lineage", exc_info=True)
            frame = None
        if frame is not None:
            try:
                if not frame.empty:
                    for row in frame.to_dict(orient="records"):
                        try:
                            _index_conn_row(index, row)
                        except Exception:
                            logger.warning("Skipped a malformed conn row", exc_info=True)
            finally:
                del frame

    for flow in flows:
        if not isinstance(flow, dict):
            continue
        try:
            uids = _matching_uids(flow, index)
        except Exception:
            logger.warning("Skipped conn attribution for one flow", exc_info=True)
            uids = []
        frames = _flow_frames(flow)
        uid = uids[0] if len(uids) == 1 else None
        if len(uids) != 1:
            flow.pop("uid", None)
        else:
            flow["uid"] = uid
        if uid is None and not frames:
            flow.pop("evidence", None)
            continue
        flow["evidence"] = [
            EvidenceRef(
                source="zeek.conn" if uid else "tshark.flow",
                uid=uid,
                frames=frames,
                t0=_float_or_none(flow.get("first_ts")),
                t1=_float_or_none(flow.get("last_ts")),
                src=_normal_host(flow.get("src")),
                dst=_normal_host(flow.get("dst")),
            ).to_dict()
        ]


def _matching_uids(flow: dict[str, Any], index: ConnIndex) -> list[str]:
    src = _normal_host(flow.get("src"))
    dst = _normal_host(flow.get("dst"))
    sport = _port_text(flow.get("sport"))
    dport = _port_text(flow.get("dport"))
    if not src or not dst or sport is None or dport is None:
        return []
    if "transport" in flow and flow["transport"] is None:
        return []
    transport = _transport(flow.get("transport")) or _transport(flow.get("proto"))
    first = _float_or_none(flow.get("first_ts"))
    last = _float_or_none(flow.get("last_ts"))
    if not transport or first is None or last is None or first > last:
        return []
    return list(
        dict.fromkeys(
            uid
            for key in ((src, sport, dst, dport), (dst, dport, src, sport))
            for conn_start, conn_end, uid in index.get((*key, transport), [])
            if conn_start <= last and first <= conn_end
        )
    )


def evidence_from_dns_records(records: Iterable[Any], *, limit: int = _EVIDENCE_CAP) -> list[dict[str, Any]]:
    """Evidence for DNS queries that carry a uid, up to the requested limit."""
    refs: list[dict[str, Any]] = []
    for record in records:
        uid = clean_uid(getattr(record, "uid", None))
        if not uid:
            continue
        # A DNS record without a time holds a placeholder ``ts`` that must not become one.
        ts = _float_or_none(getattr(record, "ts", None)) if getattr(record, "timed", True) else None
        src = _host(getattr(record, "src", None))
        dst = _host(getattr(record, "dst", None))
        refs.append(EvidenceRef(source="zeek.dns", uid=uid, frames=[], t0=ts, t1=ts, src=src, dst=dst).to_dict())
        if len(refs) >= limit:
            break
    return refs


def cap_observation_evidence(observations: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Present the first contributing observations and indicate when any were omitted."""
    refs = list(islice(observations, _EVIDENCE_CAP + 1))
    if not refs:
        return {}
    payload: dict[str, Any] = {"evidence": refs[:_EVIDENCE_CAP]}
    if len(refs) > _EVIDENCE_CAP:
        payload["evidence_sampled"] = True
    return payload


def dns_observation_evidence(records: Iterable[Any]) -> dict[str, Any]:
    return cap_observation_evidence(evidence_from_dns_records(records, limit=_EVIDENCE_CAP + 1))


def zeek_observation(source: str, *, uid: Any, ts: Any, src: Any = None, dst: Any = None) -> dict[str, Any] | None:
    """Trace one detector observation to its Zeek connection or timestamp."""
    uid = clean_uid(uid)
    ts = _float_or_none(ts)
    if uid is None and ts is None:
        return None
    return EvidenceRef(source=source, uid=uid, t0=ts, t1=ts, src=_host(src), dst=_host(dst)).to_dict()


def evidence_from_zeek_row(row: dict[str, Any], source: str) -> dict[str, Any] | None:
    """One evidence ref from a Zeek display row. File ids are not conn uids."""
    if not isinstance(row, dict):
        return None
    uid = clean_uid(row.get("uid")) or next(iter(_conn_uids(row.get("conn_uids"))), None)
    if not uid:
        return None
    ts = _float_or_none(row.get("ts"))
    src = _host(row.get("id.orig_h")) or _host(row.get("tx_hosts"))
    dst = _host(row.get("id.resp_h")) or _host(row.get("rx_hosts"))
    return EvidenceRef(source=source, uid=uid, frames=[], t0=ts, t1=ts, src=src, dst=dst).to_dict()


def lineage_from_display_tables(zeek_tables: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Evidence from the display samples of http, notice, and files logs."""
    lineage: dict[str, list[dict[str, Any]]] = {}
    for log_name, (key, source) in _DISPLAY_LOGS.items():
        frame = zeek_tables.get(log_name) if isinstance(zeek_tables, dict) else None
        if frame is None or getattr(frame, "empty", True):
            continue
        refs: list[dict[str, Any]] = []
        try:
            rows = frame.to_dict(orient="records")
        except Exception:
            logger.warning("Could not read %s for lineage", log_name, exc_info=True)
            continue
        for row in rows:
            try:
                ref = evidence_from_zeek_row(row, source)
            except Exception:
                logger.warning("Skipped an unreadable %s row for lineage", log_name, exc_info=True)
                continue
            if ref:
                refs.append(ref)
                refs.extend(
                    {**ref, "uid": uid} for uid in dict.fromkeys(_conn_uids(row.get("conn_uids"))) if uid != ref["uid"]
                )
        if refs:
            lineage[key] = refs
    return lineage


_SSL_MATCH_SECONDS = 1.0
SslSessions = dict[tuple[str, str, str, str], list[tuple[float, str]]]


def evidence_for_zeek_ssl(entry: dict[str, Any]) -> dict[str, Any] | None:
    """Evidence for the Zeek ssl.log row that emitted an alert. No guessed uid."""
    if not isinstance(entry, dict):
        return None
    uid = clean_uid(entry.get("uid"))
    ts = _float_or_none(entry.get("ts"))
    if uid is None and ts is None:
        return None
    return EvidenceRef(
        source="zeek.ssl",
        uid=uid,
        frames=[],
        t0=ts,
        t1=ts,
        src=_normal_host(entry.get("src")),
        dst=_normal_host(entry.get("dst")),
    ).to_dict()


def index_ssl_sessions(entries: list[dict[str, Any]]) -> SslSessions:
    """Index suitable Zeek TLS observations once for all certificate alerts."""
    result: SslSessions = {}
    for entry in entries:
        src, dst = _normal_host(entry.get("src")), _normal_host(entry.get("dst"))
        port = _port_text(entry.get("port"))
        client_port = _port_text(entry.get("client_port"))
        ts = _float_or_none(entry.get("ts"))
        uid = clean_uid(entry.get("uid"))
        if src and dst and port not in (None, "0") and client_port not in (None, "0") and ts is not None and uid:
            result.setdefault((src, client_port, dst, port), []).append((ts, uid))
    return result


def evidence_for_certificate_server(
    *,
    server: str,
    port: int,
    client: str,
    client_port: int,
    frame: int | None,
    epoch: float | None,
    sessions: SslSessions,
) -> dict[str, Any] | None:
    """Trace the exact certificate frame, adding a Zeek UID only for a unique session."""
    src, dst = _normal_host(client), _normal_host(server)
    uid = None
    if src and dst and epoch is not None:
        matches = {
            identifier
            for ts, identifier in sessions.get((src, str(client_port), dst, str(port)), [])
            if abs(epoch - ts) <= _SSL_MATCH_SECONDS
        }
        if len(matches) == 1:
            uid = next(iter(matches))
    if uid is None and not _valid_frame(frame):
        return None
    return EvidenceRef(
        source="zeek.ssl" if uid else "tshark.tls",
        uid=uid,
        frames=[frame] if _valid_frame(frame) else [],
        t0=epoch,
        t1=epoch,
        src=src,
        dst=dst,
    ).to_dict()


def _ip_clause(role: str, value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise LineageError(422, "invalid_address") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        raise LineageError(422, "invalid_address")
    family = "ip" if address.version == 4 else "ipv6"
    return f"{family}.{role} == {address.compressed}"


def _outward_time(value: float, *, upper: bool) -> str:
    """Enclose the float's rounding interval before rounding to microseconds."""
    if not math.isfinite(value) or abs(value) >= 2**53:
        raise LineageError(422, "invalid_time")
    uncertainty = Decimal.from_float(math.ulp(value)) / 2
    number = Decimal.from_float(value) + (uncertainty if upper else -uncertainty)
    rounded = number.quantize(_TIME_QUANTUM, rounding=ROUND_CEILING if upper else ROUND_FLOOR)
    return format(rounded, ".6f")


def _bounded_filter(text: str | None) -> str | None:
    if text is not None and len(text) > MAX_FILTER_CHARS:
        raise LineageError(422, "filter_too_large")
    return text


def _display_filter(query: LineageQuery) -> str | None:
    if query.uid is not None and (query.log is None or clean_uid(query.uid) is None):
        raise LineageError(422, "invalid_uid")
    frames = sorted({frame for frame in query.frames or [] if type(frame) is int and 1 <= frame <= _MAX_FRAME})
    # Older captures can have inverted timestamps. Explicit frame filters do not use those bounds.
    if not frames and query.t0 is not None and query.t1 is not None and float(query.t0) > float(query.t1):
        raise LineageError(422, "inverted_time")
    clauses: list[str] = []
    if query.src:
        clauses.append(_ip_clause("src", query.src))
    if query.dst:
        clauses.append(_ip_clause("dst", query.dst))
    if query.sport is not None or query.dport is not None:
        if query.proto not in {"tcp", "udp"}:
            raise LineageError(422, "proto_required")
        if query.sport is not None:
            clauses.append(f"{query.proto}.srcport == {query.sport}")
        if query.dport is not None:
            clauses.append(f"{query.proto}.dstport == {query.dport}")
    if query.t0 is not None:
        clauses.append(f"frame.time_epoch >= {_outward_time(query.t0, upper=False)}")
    if query.t1 is not None:
        clauses.append(f"frame.time_epoch <= {_outward_time(query.t1, upper=True)}")
    if frames:
        return _bounded_filter("frame.number in {" + ", ".join(str(frame) for frame in frames) + "}")
    if not clauses:
        if query.uid and query.log:
            return None
        raise LineageError(422, "empty_filter")
    return _bounded_filter(" && ".join(clauses))


def _zeek_commands(uid: str, log: str) -> tuple[str, str]:
    """Uid-selective jq and zeek-cut commands for one supported log shape."""
    quoted_uid = shlex.quote(uid)
    quoted_log = shlex.quote(log)
    if log == "files.log":
        jq_filter = "select(.uid == $uid or ((.conn_uids // []) | index($uid) != null))"
        awk = f'awk -F \'\\t\' -v uid={quoted_uid} \'$3 == uid || index("," $2 ",", "," uid ",")\''
    else:
        jq_filter = "select(.uid == $uid)"
        awk = f"awk -F '\\t' -v uid={quoted_uid} '$1 == uid'"
    fields = _ZEEK_CUT_FIELDS[log]
    jq = f"jq -c --arg uid {quoted_uid} '{jq_filter}' {quoted_log}"
    zeek_cut = f"zeek-cut {fields} < {quoted_log} | {awk}"
    return jq, zeek_cut


def build_lineage_filters(analysis: Any, query: LineageQuery) -> LineageFilterResponse:
    """Build tshark, jq, and zeek-cut commands from validated fields only."""
    display = _display_filter(query)
    name = Path(str(getattr(analysis, "pcap_path", "") or "")).name or "capture.pcap"
    tshark = None
    if display:
        tshark = f"tshark -r {shlex.quote(name)} -n -Y {shlex.quote(display)}"
    uid = clean_uid(query.uid) if query.uid else None
    jq, zeek_cut = _zeek_commands(uid, query.log) if uid and query.log else (None, None)
    if tshark is None and jq is None:
        raise LineageError(422, "empty_filter")
    return LineageFilterResponse(filter=display, tshark=tshark, jq=jq, zeek_cut=zeek_cut)


class _BoundedWrite(NamedTuple):
    byte_count: int
    packet_blocks: int
    truncated: bool
    may_have_process_info: bool = False


def _configured_capture_roots() -> list[Path]:
    """Upload, agent inbox, data root, and the legacy capture directories."""
    paths = DataPaths.resolve()
    candidates = [paths.uploads, paths.agent_input, paths.root, *(Path(item) for item in C.ALLOWED_PCAP_DIRS)]
    roots: list[Path] = []
    seen: set[tuple[int, int]] = set()
    for candidate in candidates:
        try:
            resolved = Path(candidate).expanduser().resolve()
            if not resolved.is_dir():
                continue
            info = resolved.stat()
        except OSError:
            continue
        key = (info.st_dev, info.st_ino)
        if key in seen:
            continue
        seen.add(key)
        roots.append(resolved)
    return roots


def _root_containing(directory: Path, roots: list[Path]) -> Path | None:
    for root in roots:
        try:
            directory.relative_to(root)
        except ValueError:
            continue
        return root
    return None


def open_contained_capture(raw: str) -> int:
    """Open one regular capture inside a configured root.

    The leaf is opened ``O_NOFOLLOW`` from a directory fd that is already inside
    the root. Callers must keep using this descriptor: resolving the path again
    can follow a symlink planted after the check.
    """
    if not raw or "\x00" in raw:
        raise LineageError(422, "capture_not_exportable")
    requested = Path(raw).expanduser()
    if not requested.is_absolute():
        requested = Path.cwd() / requested
    if requested.suffix.lower() not in _CAPTURE_SUFFIXES:
        raise LineageError(422, "capture_not_exportable")
    try:
        roots = _configured_capture_roots()
    except (OSError, RuntimeError, ValueError) as exc:
        raise LineageError(422, "capture_not_exportable") from exc
    if not roots:
        raise LineageError(422, "capture_not_exportable")
    try:
        parent = Path(os.path.realpath(requested.parent))
    except OSError as exc:
        raise LineageError(422, "capture_not_exportable") from exc
    root = _root_containing(parent, roots)
    if root is None:
        raise LineageError(422, "capture_not_exportable")
    try:
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise LineageError(422, "capture_not_exportable") from exc
    try:
        for part in parent.relative_to(root).parts:
            try:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError as exc:
                raise LineageError(422, "capture_not_exportable") from exc
            os.close(dir_fd)
            dir_fd = next_fd
        try:
            file_fd = os.open(requested.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except OSError as exc:
            raise LineageError(422, "capture_not_exportable") from exc
    finally:
        os.close(dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise LineageError(422, "capture_not_exportable")
    except LineageError:
        os.close(file_fd)
        raise
    except OSError as exc:
        os.close(file_fd)
        raise LineageError(422, "capture_not_exportable") from exc
    return file_fd


def _read_fd(fd: int, size: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    if not chunks:
        return None
    return b"".join(chunks)


def _hash_rest(fd: int, digest: Any) -> None:
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            return
        digest.update(chunk)


def _hash_pcap(fd: int, digest: Any, endian: str) -> int | None:
    rest = _read_fd(fd, 20)
    if rest is None or len(rest) != 20:
        if rest:
            digest.update(rest)
        return None
    digest.update(rest)
    count = 0
    while True:
        header = _read_fd(fd, 16)
        if header is None:
            return count
        if len(header) != 16:
            digest.update(header)
            return None
        digest.update(header)
        included = struct.unpack(endian + "IIII", header)[2]
        if included > 16 * 1024 * 1024:
            _hash_rest(fd, digest)
            return None
        if included:
            body = _read_fd(fd, included)
            if body is None or len(body) != included:
                if body:
                    digest.update(body)
                return None
            digest.update(body)
        count += 1


def _hash_pcapng(fd: int, digest: Any, first: bytes) -> int | None:
    length_bytes = _read_fd(fd, 4)
    if length_bytes is None or len(length_bytes) != 4:
        if length_bytes:
            digest.update(length_bytes)
        return None
    digest.update(length_bytes)
    count = 1 if struct.unpack("<I", first)[0] in _PCAPNG_PACKET_TYPES else 0
    pending = struct.unpack("<I", length_bytes)[0]
    while True:
        if not 12 <= pending <= 16 * 1024 * 1024 or pending % 4 != 0:
            _hash_rest(fd, digest)
            return None
        body = _read_fd(fd, pending - 8)
        if body is None or len(body) != pending - 8:
            if body:
                digest.update(body)
            return None
        digest.update(body)
        header = _read_fd(fd, 8)
        if header is None:
            return count
        if len(header) != 8:
            digest.update(header)
            return None
        digest.update(header)
        block_type, pending = struct.unpack("<II", header)
        if block_type in _PCAPNG_PACKET_TYPES:
            count += 1


def _hash_open_capture(fd: int, *, count_packets: bool) -> tuple[str, int | None]:
    """Hash and, when the format is recognized, count packets on this descriptor."""
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    if not count_packets:
        _hash_rest(fd, digest)
        return digest.hexdigest(), None
    first = _read_fd(fd, 4)
    if first is None:
        os.lseek(fd, 0, os.SEEK_SET)
        return digest.hexdigest(), 0
    digest.update(first)
    if first == b"\x0a\x0d\x0d\x0a":
        count: int | None = _hash_pcapng(fd, digest, first)
    elif first in _PCAP_MAGIC:
        count = _hash_pcap(fd, digest, _PCAP_MAGIC[first])
    else:
        _hash_rest(fd, digest)
        count = None
    os.lseek(fd, 0, os.SEEK_SET)
    return digest.hexdigest(), count


def _capture_version(fd: int) -> tuple[int, int, int]:
    info = os.fstat(fd)
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def export_storage() -> Iterator[None]:
    """Preserve the download contract when the snapshot or output volume fills."""
    try:
        yield
    except OSError as exc:
        if exc.errno in {errno.ENOSPC, errno.EDQUOT}:
            raise LineageError(507, "supporting_capture_storage_unavailable") from exc
        raise


@export_storage()
def copy_export_snapshot(
    raw: str, path: Path, *, expected_hash: str | None = None, check: Callable[[], None] | None = None
) -> None:
    """Copy the pinned version from an approved root into a private staging lease."""
    with os.fdopen(open_contained_capture(raw), "rb") as source:
        version = _capture_version(source.fileno())
        digest = hashlib.sha256() if expected_hash is not None else None
        remaining = version[0]
        with path.open("xb") as target:
            while remaining:
                if check:
                    check()
                chunk = source.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise LineageError(422, "capture_changed_during_export")
                if digest is not None:
                    digest.update(chunk)
                target.write(chunk)
                remaining -= len(chunk)
        if _capture_version(source.fileno()) != version:
            raise LineageError(422, "capture_changed_during_export")
        if digest is not None and digest.hexdigest() != expected_hash:
            raise LineageError(422, "capture_hash_mismatch")


@contextmanager
def _open_capture_snapshot(raw: str, workspace: Path) -> Iterator[int]:
    path = workspace / "source.capture"
    copy_export_snapshot(raw, path)
    path.chmod(stat.S_IRUSR)
    with path.open("rb") as snapshot:
        path.unlink()
        yield snapshot.fileno()


def _read_stream(stream: Any, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            break
        if not isinstance(chunk, bytes):
            raise LineageError(422, "supporting_export_failed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _may_have_process_info(block_type: int, body: bytes) -> bool:
    """Inspect the little-endian pcapng emitted by our TShark writer."""
    if block_type == 0x80000001:  # Darwin process information block
        return True
    if block_type in (0x00000BAD, 0x40000BAD):
        # Wireshark PEN and process-information entry, including unreferenced descriptions.
        return len(body) >= 12 and struct.unpack_from("<II", body) == (32622, 3)
    if block_type not in (2, 6):
        return False
    if len(body) < 24:
        raise LineageError(422, "supporting_export_failed")
    captured = struct.unpack_from("<I", body, 12)[0]
    end = len(body) - 4  # trailing block length
    offset = 20 + ((captured + 3) & ~3)
    if offset > end:
        raise LineageError(422, "supporting_export_failed")
    while offset < end:
        if offset + 4 > end:
            raise LineageError(422, "supporting_export_failed")
        option, size = struct.unpack_from("<HH", body, offset)
        if option in (8, 32769, 32771):  # epb_processid_threadid and Darwin process references
            return True
        offset += 4 + ((size + 3) & ~3)
        if offset > end:
            raise LineageError(422, "supporting_export_failed")
    return False


def _copy_bounded_pcapng(stream: Any, dest: BinaryIO, max_bytes: int, max_packets: int) -> _BoundedWrite:
    """Copy complete pcapng blocks that fit under both caps.

    A block that would pass either cap is left unread on disk. The byte ceiling
    is therefore a property of the writer, not of a later cleanup step.
    """
    written = 0
    packets = 0
    may_have_process_info = False
    while True:
        header = _read_stream(stream, 8)
        if not header:
            break
        if len(header) != 8:
            raise LineageError(422, "supporting_export_failed")
        block_type, block_len = struct.unpack("<II", header)
        if block_len < 12 or block_len % 4 != 0:
            raise LineageError(422, "supporting_export_failed")
        is_packet = block_type in _PCAPNG_PACKET_TYPES
        if (is_packet and packets >= max_packets) or written + block_len > max_bytes:
            if written + block_len > max_bytes and packets == 0:
                raise LineageError(413, "supporting_pcap_too_large")
            return _BoundedWrite(written, packets, True, may_have_process_info)
        body = _read_stream(stream, block_len - 8)
        if len(body) != block_len - 8:
            raise LineageError(422, "supporting_export_failed")
        may_have_process_info |= _may_have_process_info(block_type, body)
        dest.write(header)
        dest.write(body)
        written += block_len
        if is_packet:
            packets += 1
    return _BoundedWrite(written, packets, False, may_have_process_info)


def _spawn_parser(
    argv: list[str],
    env: dict[str, str],
    *,
    pass_fds: tuple[int, ...] = (),
) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        argv,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=pass_fds,
    )


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    except OSError:
        return


def _drain_stream(stream: Any, sink: bytearray) -> None:
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                return
            if len(sink) < 65536:
                sink.extend(chunk[: 65536 - len(sink)])
    except Exception:
        logger.warning("Could not read parser diagnostics", exc_info=True)


@lru_cache(maxsize=8)
def _enabled_export_heuristics(tshark: str, protocols: str, modified_ns: int) -> tuple[str, ...]:
    """Read the installed dissector registry once per binary revision and protocol set."""
    argv, env = parser_command(
        [tshark, "-G", "heuristic-decodes", "--disable-all-protocols", "--enable-protocol", protocols]
    )
    try:
        probe = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise LineageError(503, "supporting_export_failed") from exc
    rows = [line.split(b"\t", 5) for line in probe.stdout.splitlines()]
    if not rows or any(len(row) < 5 or row[2] not in (b"T", b"F") or not row[4].isascii() for row in rows):
        raise LineageError(503, "supporting_export_failed")
    return tuple(row[4].decode("ascii") for row in rows if row[2] == b"T")


def _export_protocol_args(tshark: str, display_filter: str) -> list[str]:
    """Dissect only the frame layer when a validated filter reads nothing deeper.

    Address and port filters keep full dissection. A list of link and tunnel dissectors can't cover every
    encapsulation (QinQ, PBB, Cisco HDLC, radiotap, L2TP, GTP-U and Teredo all lost their frames under
    one), and an export that silently selects nothing is worse than the reduced parser surface.
    """
    if re.search(r"\b(?:ip|ipv6|tcp|udp)\.", display_filter):
        return []
    protocols = "frame"
    args = ["--disable-all-protocols", "--enable-protocol", protocols]
    # Turning a protocol back on also enables its heuristic entry points. Their names vary by version.
    try:
        modified_ns = os.stat(tshark).st_mtime_ns
    except OSError as exc:
        raise LineageError(503, "tshark_not_found") from exc
    for name in _enabled_export_heuristics(tshark, protocols, modified_ns):
        args.extend(["--disable-heuristic", name])
    return args


def _tshark_argv(args: list[str], display_filter: str) -> tuple[list[str], dict[str, str]]:
    tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
    if not tshark:
        raise LineageError(503, "tshark_not_found")
    return parser_command([tshark, *_export_protocol_args(tshark, display_filter), *args])


@contextmanager
def _running_parser(
    args: list[str], *, pass_fds: tuple[int, ...] = (), display_filter: str = ""
) -> Iterator[tuple[Any, bytearray]]:
    """Bound pipe reads as well as process exit, and collect limited diagnostics."""
    argv, env = _tshark_argv(args, display_filter)
    proc = _spawn_parser(argv, env, pass_fds=pass_fds)
    stderr = bytearray()
    timed_out = threading.Event()

    def expire() -> None:
        timed_out.set()
        _terminate(proc)

    timer = threading.Timer(_EXPORT_PARSER_TIMEOUT, expire)
    timer.daemon = True
    drain = threading.Thread(target=_drain_stream, args=(proc.stderr, stderr), daemon=True)
    drain.start()
    timer.start()
    try:
        yield proc, stderr
        if timed_out.is_set():
            raise LineageError(422, "supporting_export_failed")
    except subprocess.TimeoutExpired as exc:
        raise LineageError(422, "supporting_export_failed") from exc
    finally:
        timer.cancel()
        if proc.poll() is None:
            _terminate(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                logger.warning("Supporting-capture parser did not exit after termination")
        if proc.stdout is not None:
            proc.stdout.close()
        drain.join(timeout=5)
        if proc.stderr is not None and not drain.is_alive():
            proc.stderr.close()


def _write_supporting_capture(
    capture_fd: int,
    display_filter: str,
    output: Path,
    *,
    max_bytes: int,
    max_packets: int,
    scan_limit: int | None,
    input_packets: int | None,
) -> tuple[_BoundedWrite, bool]:
    """Stream matched packets to ``output``. Returns the write stats and scan completeness."""
    args = ["-n", "-r", f"/dev/fd/{capture_fd}", "-Y", display_filter]
    incomplete = False
    if type(scan_limit) is int and scan_limit > 0:
        args.extend(["-c", str(scan_limit)])
        if input_packets is None or input_packets > scan_limit:
            incomplete = True
    args.extend(["-F", "pcapng", "-w", "-"])
    with _running_parser(args, pass_fds=(capture_fd,), display_filter=display_filter) as (proc, stderr):
        with output.open("wb") as handle:
            stats = _copy_bounded_pcapng(proc.stdout, handle, max_bytes, max_packets)
        killed = False
        if stats.truncated:
            incomplete = True
            if proc.poll() is None:
                killed = True
                _terminate(proc)
        code = proc.wait(timeout=_EXPORT_PARSER_TIMEOUT)
        if code != 0 and not (killed and code == -signal.SIGKILL):
            logger.warning("tshark export failed: %s", bytes(stderr[:500]).decode("utf-8", "replace"))
            raise LineageError(422, "supporting_export_failed")
    return stats, incomplete


def _strip_process_info(output: Path) -> None:
    tool = find_bin("editcap")
    if not tool:
        raise LineageError(503, "process_redaction_unavailable")
    clean = output.with_name("process-redacted.pcapng")
    argv, env = parser_command([tool, "--discard-process-info", str(output), str(clean)])
    try:
        result = subprocess.run(
            argv,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_EXPORT_PARSER_TIMEOUT,
            check=False,
        )
        if result.returncode or not clean.is_file():
            raise LineageError(503, "process_redaction_unavailable")
        if clean.stat().st_size > MAX_EXPORT_BYTES:
            raise LineageError(413, "supporting_pcap_too_large")
        with clean.open("rb") as source, open(os.devnull, "wb") as discard:
            checked = _copy_bounded_pcapng(source, discard, MAX_EXPORT_BYTES, MAX_EXPORT_PACKETS)
        if checked.truncated or checked.may_have_process_info:
            raise LineageError(503, "process_redaction_unavailable")
        clean.replace(output)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LineageError(503, "process_redaction_unavailable") from exc


def _verified_packet_count(output: Path, expected: int) -> int:
    args = ["-n", "-r", str(output), "-T", "fields", "-e", "frame.number"]
    with _running_parser(args) as (proc, stderr):
        # One ASCII frame number and a newline per expected packet.
        max_output = (expected + 1) * 11
        stdout = proc.stdout.read(max_output) if proc.stdout is not None else b""
        if len(stdout) >= max_output or proc.wait(timeout=_EXPORT_PARSER_TIMEOUT) != 0:
            logger.warning("tshark recount failed: %s", bytes(stderr[:500]).decode("utf-8", "replace"))
            raise LineageError(422, "supporting_export_failed")
    packet_count = len([line for line in stdout.splitlines() if line.strip()])
    if packet_count != expected:
        raise LineageError(422, "supporting_export_failed")
    return packet_count


def export_supporting_zip(analysis: Any, query: LineageQuery) -> Path:
    """Write a supporting pcapng and manifest into a zip, and return the zip path.

    The stored capture is copied from a contained descriptor. The hash and
    tshark both use the private snapshot. Matched packets are capped while the
    pcapng is written, and a separate scan limit is what marks an incomplete
    search. The caller deletes the returned file's parent directory.
    """
    commands = build_lineage_filters(analysis, query)
    if not commands.filter:
        raise LineageError(422, "display_filter_required")
    workspace: Path | None = None
    try:
        workspace = Path(tempfile.mkdtemp(prefix="pcap-hunter-lineage-"))
        with _open_capture_snapshot(str(getattr(analysis, "pcap_path", "") or ""), workspace) as capture_fd:
            return export_snapshot_zip(capture_fd, getattr(analysis, "pcap_hash", ""), commands, workspace)
    except Exception:
        if workspace is not None:
            shutil.rmtree(workspace, ignore_errors=True)
        raise


@export_storage()
def export_snapshot_zip(capture_fd: int, expected_hash: str, commands: LineageFilterResponse, workspace: Path) -> Path:
    """Filter, redact, recount and package a single already pinned capture."""
    display_filter = commands.filter
    if not display_filter:
        raise LineageError(422, "display_filter_required")
    output = workspace / "supporting.pcapng"
    digest, input_packets = _hash_open_capture(capture_fd, count_packets=bool(MAX_EXPORT_SCAN_PACKETS))
    if expected_hash and _SHA256_RE.fullmatch(expected_hash) and expected_hash.lower() != digest:
        raise LineageError(422, "capture_hash_mismatch")
    os.lseek(capture_fd, 0, os.SEEK_SET)
    stats, incomplete = _write_supporting_capture(
        capture_fd,
        display_filter,
        output,
        max_bytes=MAX_EXPORT_BYTES,
        max_packets=MAX_EXPORT_PACKETS,
        scan_limit=MAX_EXPORT_SCAN_PACKETS,
        input_packets=input_packets,
    )
    if output.stat().st_size != stats.byte_count or stats.byte_count > MAX_EXPORT_BYTES:
        raise LineageError(413, "supporting_pcap_too_large")
    if stats.may_have_process_info:
        _strip_process_info(output)
    packet_count = _verified_packet_count(output, stats.packet_blocks)
    manifest = {
        "filter": display_filter,
        "capture_sha256": digest,
        "packet_count": packet_count,
        "byte_count": output.stat().st_size,
        "process_metadata": "removed" if stats.may_have_process_info else "absent",
        "truncated": stats.truncated,
        "incomplete_search": incomplete,
        "tshark": commands.tshark,
        "jq": commands.jq,
        "zeek_cut": commands.zeek_cut,
    }
    zip_path = workspace / "supporting.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.write(output, "supporting.pcapng")
        bundle.writestr("manifest.json", json.dumps(manifest, sort_keys=True, indent=2))
    output.unlink(missing_ok=True)
    return zip_path
