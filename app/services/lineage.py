"""Copy-ready packet lineage and bounded supporting-capture export.

Filters are built only from validated fields. The capture path is the stored
analysis path, never a path or display filter supplied by the caller.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import zipfile
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any, BinaryIO, Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, field_validator

from app import config as C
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
MAX_FILTER_CHARS = 131_072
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
    "files.log": "fuid conn_uids tx_hosts rx_hosts mime_type filename ts",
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


def flow_lineage_payload(flow: dict[str, Any]) -> dict[str, Any]:
    """Lineage for one flow. The frame list is a sample when it is narrower than the extent."""
    frames: list[int] = []
    for item in flow.get("frames") or []:
        if type(item) is int and 1 <= item <= _MAX_FRAME and item not in frames:
            frames.append(item)
    cap = C.MAX_FLOW_SAMPLES if C.MAX_FLOW_SAMPLES > 0 else None
    stored = frames if cap is None else frames[:cap]
    frame_min = flow.get("frame_min")
    frame_max = flow.get("frame_max")
    minimum = frame_min if type(frame_min) is int and frame_min > 0 else None
    maximum = frame_max if type(frame_max) is int and frame_max > 0 else None
    extent = maximum - minimum + 1 if minimum is not None and maximum is not None and maximum >= minimum else None
    sampled = bool(extent is not None and extent > len(stored)) or (cap is not None and len(frames) > cap)
    transport = _transport(flow.get("transport")) or None
    return {
        "transport": transport,
        "uid": clean_uid(flow.get("uid")),
        "frames": stored,
        "frame_min": minimum,
        "frame_max": maximum,
        "frames_sampled": sampled,
        "frames_cap": cap,
    }


def read_flow_lineage(value: Any) -> dict[str, Any]:
    """Upgrade a stored sidecar. A missing document is the pre-sidecar snapshot."""
    import json

    from app.contracts.blobs import decode_blob, upgrade_blob

    if isinstance(value, dict) and value.get("kind") == "flow_lineage" and "data" in value:
        data = decode_blob("flow_lineage", json.dumps(value))
    else:
        data = upgrade_blob("flow_lineage", 0, {})
    if not isinstance(data, dict):
        data = {}
    return {"schema_version": 1, **data}


def saved_flow_queries(record: dict[str, Any], sidecar: dict[str, Any] | None) -> dict[str, Any] | None:
    """Build the sample query and, when the frame list is incomplete, the full-flow query.

    Transport comes from the sidecar. The flow's own ``proto`` is the highest
    layer, so an HTTP or TLS row does not supply port predicates by itself.
    """
    if not isinstance(record, dict):
        return None
    side = sidecar if isinstance(sidecar, dict) else {}
    transport = side.get("transport") if side.get("transport") in {"tcp", "udp"} else None
    proto_text = str(record.get("proto") or "").strip().lower()
    proto = transport or (proto_text if proto_text in {"tcp", "udp"} else None)
    src = _host(record.get("src"))
    dst = _host(record.get("dst"))
    sport = _port_text(record.get("sport"))
    dport = _port_text(record.get("dport"))
    t0 = _float_or_none(record.get("first_ts"))
    t1 = _float_or_none(record.get("last_ts"))
    frames = [frame for frame in side.get("frames") or [] if type(frame) is int and frame > 0]
    uid = clean_uid(side.get("uid"))
    query: dict[str, Any] = {}
    if src:
        query["src"] = src
    if dst:
        query["dst"] = dst
    if proto and (sport is not None or dport is not None):
        query["proto"] = proto
        if sport is not None:
            query["sport"] = int(sport)
        if dport is not None:
            query["dport"] = int(dport)
    if t0 is not None:
        query["t0"] = t0
    if t1 is not None:
        query["t1"] = t1
    if uid:
        query["uid"] = uid
        query["log"] = "conn.log"
    sampled = side.get("frames_sampled") is True
    endpoint = dict(query)
    if frames:
        query["frames"] = frames
    if not query:
        return None
    full_flow = endpoint or None if sampled and frames else None
    return {"query": query, "full_flow": full_flow, "frames_sampled": bool(sampled and frames)}


def clean_uid(value: Any) -> str | None:
    """Return a Zeek uid, or None when the value is missing or not a token."""
    if value is None or isinstance(value, bool) or isinstance(value, float):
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
    if value is None or isinstance(value, bool) or isinstance(value, float):
        return None
    text = str(value).strip()
    if text in {"", "-", "nan", "None"}:
        return None
    return text


def _first_conn_uid(value: Any) -> str | None:
    """First connection uid. ``fuid`` is a file id and is never accepted here."""
    if isinstance(value, str):
        parts = value.replace("[", " ").replace("]", " ").split(",")
        for part in parts:
            uid = clean_uid(part)
            if uid:
                return uid
        return None
    if isinstance(value, list):
        for part in value:
            uid = clean_uid(part)
            if uid:
                return uid
    return None


def _flow_frames(flow: dict[str, Any]) -> list[int]:
    frames: list[int] = []
    for item in flow.get("frames") or []:
        if type(item) is int and item > 0:
            frames.append(item)
    if frames:
        return frames
    frame_min = flow.get("frame_min")
    frame_max = flow.get("frame_max")
    if type(frame_min) is int and frame_min > 0:
        if type(frame_max) is int and frame_max > frame_min:
            return [frame_min, frame_max]
        return [frame_min]
    return []


def _intervals_overlap(
    flow_start: float | None,
    flow_end: float | None,
    conn_start: float | None,
    conn_end: float | None,
) -> bool:
    """True when the two closed intervals overlap. Missing times do not exclude a row."""
    if conn_start is None or (flow_start is None and flow_end is None):
        return True
    start = flow_start if flow_start is not None else flow_end
    end = flow_end if flow_end is not None else flow_start
    if start is None or end is None:
        return True
    if start > end:
        start, end = end, start
    finish = conn_start if conn_end is None else conn_end
    if finish < conn_start:
        finish = conn_start
    return conn_start <= end and start <= finish


def _conn_bounds(row: dict[str, Any]) -> tuple[float | None, float | None]:
    start = _float_or_none(row.get("ts"))
    if start is None:
        return None, None
    duration = _float_or_none(row.get("duration"))
    if duration is None or duration < 0:
        return start, start
    return start, start + duration


def _index_conn_row(
    index: dict[tuple[str, str, str, str, str], list[tuple[float | None, float | None, str]]], row: Any
) -> None:
    if not isinstance(row, dict):
        return
    uid = clean_uid(row.get("uid"))
    src = _normal_host(row.get("id.orig_h"))
    dst = _normal_host(row.get("id.resp_h"))
    sport = _port_text(row.get("id.orig_p"))
    dport = _port_text(row.get("id.resp_p"))
    if not uid or not src or not dst or sport is None or dport is None:
        return
    start, end = _conn_bounds(row)
    index.setdefault((src, sport, dst, dport, _transport(row.get("proto"))), []).append((start, end, uid))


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
    index: dict[tuple[str, str, str, str, str], list[tuple[float | None, float | None, str]]] = {}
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


def _matching_uids(
    flow: dict[str, Any],
    index: dict[tuple[str, str, str, str, str], list[tuple[float | None, float | None, str]]],
) -> list[str]:
    src = _normal_host(flow.get("src"))
    dst = _normal_host(flow.get("dst"))
    sport = _port_text(flow.get("sport"))
    dport = _port_text(flow.get("dport"))
    if not src or not dst or sport is None or dport is None:
        return []
    transport = _transport(flow.get("transport")) or _transport(flow.get("proto"))
    first = _float_or_none(flow.get("first_ts"))
    last = _float_or_none(flow.get("last_ts"))
    found: list[str] = []
    seen: set[str] = set()
    protos = (transport, "") if transport else ("",)
    for key in ((src, sport, dst, dport), (dst, dport, src, sport)):
        for proto in protos:
            for conn_start, conn_end, uid in index.get((*key, proto), []):
                if uid in seen or not _intervals_overlap(first, last, conn_start, conn_end):
                    continue
                seen.add(uid)
                found.append(uid)
    return found


def evidence_from_dns_records(records: list[Any], *, limit: int = _EVIDENCE_CAP) -> list[dict[str, Any]]:
    """Evidence for DNS queries that carry a uid, capped per detection."""
    refs: list[dict[str, Any]] = []
    for record in records:
        uid = clean_uid(getattr(record, "uid", None))
        if not uid:
            continue
        ts = _float_or_none(getattr(record, "ts", None))
        src = _host(getattr(record, "src", None))
        dst = _host(getattr(record, "dst", None))
        refs.append(EvidenceRef(source="zeek.dns", uid=uid, frames=[], t0=ts, t1=ts, src=src, dst=dst).to_dict())
        if len(refs) >= limit:
            break
    return refs


def evidence_from_zeek_row(row: dict[str, Any], source: str) -> dict[str, Any] | None:
    """One evidence ref from a Zeek display row. File ids are not conn uids."""
    if not isinstance(row, dict):
        return None
    uid = clean_uid(row.get("uid")) or _first_conn_uid(row.get("conn_uids"))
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
        if refs:
            lineage[key] = refs
    return lineage


_SSL_MATCH_SECONDS = 1.0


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


def evidence_for_certificate_server(
    observations: list[Any],
    entries: list[Any],
) -> dict[str, Any] | None:
    """Evidence for one server's own certificate observations.

    A Zeek uid is included only when exactly one ssl.log row at that server and
    port overlaps an observation. Several rows omit the uid. The frames are the
    observations', never another server's.
    """
    frames: list[int] = []
    epochs: list[float] = []
    client = None
    dst = None
    port = None
    for observation in observations:
        if not isinstance(observation, dict):
            continue
        if dst is None:
            dst = _normal_host(observation.get("server_ip"))
        if port is None:
            port = observation.get("port")
        number = observation.get("frame_number")
        if type(number) is int and 1 <= number <= _MAX_FRAME and number not in frames:
            frames.append(number)
        epoch = _float_or_none(observation.get("epoch"))
        if epoch is not None:
            epochs.append(epoch)
        if client is None:
            client = _normal_host(observation.get("client_ip"))
    uid, zeek_src = _unique_ssl_uid(dst, port, epochs, entries)
    if uid is None and not frames:
        return None
    t0 = min(epochs) if epochs else None
    t1 = max(epochs) if epochs else None
    return EvidenceRef(
        source="zeek.ssl" if uid else "tshark.tls",
        uid=uid,
        frames=frames,
        t0=t0,
        t1=t1,
        src=zeek_src or client,
        dst=dst,
    ).to_dict()


def _unique_ssl_uid(
    dst: str | None,
    port: Any,
    epochs: list[float],
    entries: list[Any],
) -> tuple[str | None, str | None]:
    """Return the only ssl.log uid at this server, or none when attribution is ambiguous."""
    port_text = _port_text(port)
    if not dst or port_text is None:
        return None, None
    matched: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or _normal_host(entry.get("dst")) != dst:
            continue
        if _port_text(entry.get("port")) != port_text:
            continue
        if epochs:
            ts = _float_or_none(entry.get("ts"))
            if ts is None or not any(abs(ts - epoch) <= _SSL_MATCH_SECONDS for epoch in epochs):
                continue
        matched.append(entry)
    uids: list[str] = []
    src = None
    for entry in matched:
        uid = clean_uid(entry.get("uid"))
        if not uid or uid in uids:
            continue
        uids.append(uid)
        if src is None:
            src = _normal_host(entry.get("src"))
    if len(uids) == 1:
        return uids[0], src
    return None, None


def _ip_clause(role: str, value: str) -> str:
    if "%" in value:
        # A zone index survives IPv6 formatting (`fe80::1%en0`) and tshark parses `%` as modulo.
        raise LineageError(422, "invalid_address")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise LineageError(422, "invalid_address") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        raise LineageError(422, "invalid_address")
    family = "ip" if address.version == 4 else "ipv6"
    text = address.compressed if address.version == 6 else str(address)
    if "%" in text:
        raise LineageError(422, "invalid_address")
    return f"{family}.{role} == {text}"


def _outward_time(value: float, *, upper: bool) -> str:
    """Format an epoch bound outward to microsecond precision."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise LineageError(422, "invalid_time")
    number = Decimal(format(float(value), ".12f"))
    rounded = number.quantize(_TIME_QUANTUM, rounding=ROUND_CEILING if upper else ROUND_FLOOR)
    return format(rounded, ".6f")


def _bounded_filter(text: str | None) -> str | None:
    if text is not None and len(text) > MAX_FILTER_CHARS:
        raise LineageError(422, "filter_too_large")
    return text


def _display_filter(query: LineageQuery) -> str | None:
    if query.uid is not None and (query.log is None or clean_uid(query.uid) is None):
        raise LineageError(422, "invalid_uid")
    if query.t0 is not None and query.t1 is not None and float(query.t0) > float(query.t1):
        raise LineageError(422, "inverted_time")
    frames = sorted({frame for frame in query.frames or [] if type(frame) is int and 1 <= frame <= _MAX_FRAME})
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
        return _bounded_filter("frame.number in {" + " ".join(str(frame) for frame in frames) + "}")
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
        jq_filter = "select((.conn_uids // []) | index($uid))"
        awk = f'awk -F \'\\t\' -v uid={quoted_uid} \'index("," $2 ",", "," uid ",")\''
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


def _open_contained_capture(raw: str) -> int:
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
    roots = _configured_capture_roots()
    if not roots:
        raise LineageError(422, "capture_not_exportable")
    try:
        parent = Path(os.path.realpath(requested.parent))
    except OSError as exc:
        raise LineageError(422, "capture_not_exportable") from exc
    root = _root_containing(parent, roots)
    if root is None:
        raise LineageError(422, "capture_not_exportable")
    dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parent.relative_to(root).parts:
            try:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError as exc:
                raise LineageError(422, "capture_not_exportable") from exc
            os.close(dir_fd)
            dir_fd = next_fd
        try:
            file_fd = os.open(requested.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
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
        if pending < 12 or pending % 4 != 0:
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


def _hash_open_capture(fd: int) -> tuple[str, int | None]:
    """Hash and, when the format is recognized, count packets on this descriptor."""
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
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


def _require_stored_hash(analysis: Any, digest: str) -> None:
    """Reject frame export when a stored digest does not match this snapshot."""
    stored = str(getattr(analysis, "pcap_hash", "") or "")
    if _SHA256_RE.fullmatch(stored) and stored.lower() != digest:
        raise LineageError(422, "capture_hash_mismatch")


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


def _copy_bounded_pcapng(stream: Any, dest: BinaryIO, max_bytes: int, max_packets: int) -> _BoundedWrite:
    """Copy complete pcapng blocks that fit under both caps.

    A block that would pass either cap is left unread on disk. The byte ceiling
    is therefore a property of the writer, not of a later cleanup step.
    """
    written = 0
    packets = 0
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
            return _BoundedWrite(written, packets, True)
        body = _read_stream(stream, block_len - 8)
        if len(body) != block_len - 8:
            raise LineageError(422, "supporting_export_failed")
        dest.write(header)
        dest.write(body)
        written += block_len
        if is_packet:
            packets += 1
    return _BoundedWrite(written, packets, False)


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


def _tshark_argv(args: list[str]) -> tuple[list[str], dict[str, str]]:
    tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
    if not tshark:
        raise LineageError(503, "tshark_not_found")
    return parser_command([tshark, *args])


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
    argv, env = _tshark_argv(args)
    proc = _spawn_parser(argv, env, pass_fds=(capture_fd,))
    stderr = bytearray()
    drain = threading.Thread(target=_drain_stream, args=(proc.stderr, stderr), daemon=True)
    drain.start()
    killed = False
    stats: _BoundedWrite | None = None
    try:
        with output.open("wb") as handle:
            try:
                stats = _copy_bounded_pcapng(proc.stdout, handle, max_bytes, max_packets)
            except Exception:
                killed = True
                _terminate(proc)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                raise
        if stats.truncated:
            killed = True
            incomplete = True
            _terminate(proc)
        if proc.stdout is not None:
            proc.stdout.close()
        drain.join(timeout=5)
        try:
            code = proc.wait(timeout=120)
        except subprocess.TimeoutExpired as exc:
            _terminate(proc)
            raise LineageError(422, "supporting_export_failed") from exc
    finally:
        if proc.stdout is not None and not proc.stdout.closed:
            proc.stdout.close()
        drain.join(timeout=1)
    if stats is None:
        raise LineageError(422, "supporting_export_failed")
    if not killed and code != 0:
        logger.warning("tshark export failed: %s", bytes(stderr[:500]).decode("utf-8", "replace"))
        raise LineageError(422, "supporting_export_failed")
    return stats, incomplete


def _verified_packet_count(output: Path, expected: int) -> int:
    argv, env = _tshark_argv(["-n", "-r", str(output), "-T", "fields", "-e", "frame.number"])
    proc = _spawn_parser(argv, env)
    stderr = bytearray()
    drain = threading.Thread(target=_drain_stream, args=(proc.stderr, stderr), daemon=True)
    drain.start()
    try:
        stdout = proc.stdout.read() if proc.stdout is not None else b""
        if proc.stdout is not None:
            proc.stdout.close()
        drain.join(timeout=5)
        try:
            code = proc.wait(timeout=120)
        except subprocess.TimeoutExpired as exc:
            _terminate(proc)
            raise LineageError(422, "supporting_export_failed") from exc
    finally:
        drain.join(timeout=1)
    if code != 0:
        logger.warning("tshark recount failed: %s", bytes(stderr[:500]).decode("utf-8", "replace"))
        raise LineageError(422, "supporting_export_failed")
    packet_count = len([line for line in stdout.splitlines() if line.strip()])
    if packet_count != expected:
        raise LineageError(422, "supporting_export_failed")
    return packet_count


def export_supporting_zip(analysis: Any, query: LineageQuery) -> Path:
    """Write a supporting pcapng and manifest into a zip, and return the zip path.

    The stored capture is opened once under the configured roots. The hash and
    tshark both use that file descriptor. Matched packets are capped while the
    pcapng is written, and a separate scan limit is what marks an incomplete
    search. The caller deletes the returned file's parent directory.
    """
    commands = build_lineage_filters(analysis, query)
    if not commands.filter:
        raise LineageError(422, "display_filter_required")
    capture_fd: int | None = None
    workspace: Path | None = None
    try:
        capture_fd = _open_contained_capture(str(getattr(analysis, "pcap_path", "") or ""))
        digest, input_packets = _hash_open_capture(capture_fd)
        _require_stored_hash(analysis, digest)
        os.lseek(capture_fd, 0, os.SEEK_SET)
        workspace = Path(tempfile.mkdtemp(prefix="pcap-hunter-lineage-"))
        output = workspace / "supporting.pcapng"
        stats, incomplete = _write_supporting_capture(
            capture_fd,
            commands.filter,
            output,
            max_bytes=MAX_EXPORT_BYTES,
            max_packets=MAX_EXPORT_PACKETS,
            scan_limit=MAX_EXPORT_SCAN_PACKETS,
            input_packets=input_packets,
        )
        if output.stat().st_size != stats.byte_count or stats.byte_count > MAX_EXPORT_BYTES:
            raise LineageError(413, "supporting_pcap_too_large")
        packet_count = _verified_packet_count(output, stats.packet_blocks)
        manifest = {
            "filter": commands.filter,
            "capture_sha256": digest,
            "packet_count": packet_count,
            "byte_count": stats.byte_count,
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
    except Exception:
        if workspace is not None:
            shutil.rmtree(workspace, ignore_errors=True)
        raise
    finally:
        if capture_fd is not None:
            os.close(capture_fd)
