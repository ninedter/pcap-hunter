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
import re
import shlex
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, field_validator

from app import config as C
from app.contracts.findings import EvidenceRef
from app.security.parser_exec import parser_command
from app.utils.common import find_bin

logger = logging.getLogger(__name__)

MAX_EXPORT_PACKETS = 10_000
MAX_EXPORT_BYTES = 32 * 1024 * 1024
_EVIDENCE_CAP = 20
_UID_RE = re.compile(r"^[A-Za-z0-9]{1,20}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CAPTURE_SUFFIXES = {".pcap", ".pcapng", ".cap"}
_DISPLAY_LOGS = {
    "http.log": ("http", "zeek.http"),
    "notice.log": ("notice", "zeek.notice"),
    "files.log": ("files", "zeek.files"),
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
        if any(frame < 1 for frame in value) or len(value) > MAX_EXPORT_PACKETS:
            raise ValueError("invalid frame list")
        return value


class LineageFilterResponse(BaseModel):
    """Copy-ready commands. ``filter`` is omitted when only a Zeek uid is known."""

    model_config = ConfigDict(extra="forbid")

    filter: str | None = None
    tshark: str | None = None
    jq: str | None = None
    zeek_cut: str | None = None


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
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return None
        value = int(value)
    text = str(value).strip()
    if text.endswith(".0") and text[:-2].isdigit():
        text = text[:-2]
    if not text.isdigit():
        return None
    number = int(text)
    if not 0 <= number <= 65535:
        return None
    return str(number)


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


def _times_overlap(first: float | None, last: float | None, conn_ts: float | None) -> bool:
    """Require overlap only when both the flow and the conn row have times."""
    if conn_ts is None or (first is None and last is None):
        return True
    start = first if first is not None else last
    end = last if last is not None else first
    if start is None or end is None:
        return True
    return (start - 1) <= conn_ts <= (end + 1)


def attach_conn_uids(flows: list[dict[str, Any]], conn_log_path: str | None) -> None:
    """Stamp conn uids onto flows and attach evidence when a uid or frame exists.

    ``conn.log`` is read here, up to ``ZEEK_ANALYSIS_MAX_ROWS``, because the
    runner's display load of that log is capped at ``ZEEK_DISPLAY_ROWS`` and
    must stay that way. Rows without ports are ignored so a port-less conn
    sample cannot be attributed to a flow.
    """
    if not flows:
        return
    index: dict[tuple[str, str, str, str], list[tuple[float | None, str]]] = {}
    if conn_log_path:
        from app.pipeline.zeek import load_zeek_any

        cap = C.ZEEK_ANALYSIS_MAX_ROWS if C.ZEEK_ANALYSIS_MAX_ROWS > 0 else None
        frame = load_zeek_any(conn_log_path, max_rows=cap)
        try:
            if not frame.empty:
                for row in frame.to_dict(orient="records"):
                    uid = clean_uid(row.get("uid"))
                    src = _host(row.get("id.orig_h"))
                    dst = _host(row.get("id.resp_h"))
                    sport = _port_text(row.get("id.orig_p"))
                    dport = _port_text(row.get("id.resp_p"))
                    if not uid or not src or not dst or sport is None or dport is None:
                        continue
                    index.setdefault((src, sport, dst, dport), []).append((_float_or_none(row.get("ts")), uid))
        finally:
            del frame

    for flow in flows:
        if not isinstance(flow, dict):
            continue
        uid = _matching_uid(flow, index)
        frames = _flow_frames(flow)
        if uid:
            flow["uid"] = uid
        if not uid and not frames:
            continue
        flow["evidence"] = [
            EvidenceRef(
                source="zeek.conn" if uid else "tshark.flow",
                uid=uid,
                frames=frames,
                t0=_float_or_none(flow.get("first_ts")),
                t1=_float_or_none(flow.get("last_ts")),
                src=_host(flow.get("src")),
                dst=_host(flow.get("dst")),
            ).to_dict()
        ]


def _matching_uid(
    flow: dict[str, Any],
    index: dict[tuple[str, str, str, str], list[tuple[float | None, str]]],
) -> str | None:
    src = _host(flow.get("src"))
    dst = _host(flow.get("dst"))
    sport = _port_text(flow.get("sport"))
    dport = _port_text(flow.get("dport"))
    if not src or not dst or sport is None or dport is None:
        return None
    first = _float_or_none(flow.get("first_ts"))
    last = _float_or_none(flow.get("last_ts"))
    for key in ((src, sport, dst, dport), (dst, dport, src, sport)):
        for conn_ts, uid in index.get(key, []):
            if _times_overlap(first, last, conn_ts):
                return uid
    return None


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


def _epoch_from_observed(value: Any) -> float | None:
    number = _float_or_none(value)
    if number is not None:
        return number
    if not isinstance(value, str) or not value:
        return None
    from datetime import datetime

    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def attach_tls_lineage(result: dict[str, Any]) -> None:
    """Attach evidence to certificate alerts that have a Zeek uid or a frame."""
    alerts = result.get("certificate_alerts")
    if not isinstance(alerts, list):
        return
    certificates = result.get("certificates") if isinstance(result.get("certificates"), list) else []
    summary = result.get("zeek_ssl_summary") if isinstance(result.get("zeek_ssl_summary"), dict) else {}
    entries = summary.get("entries") if isinstance(summary.get("entries"), list) else []
    for alert in alerts:
        if not isinstance(alert, dict) or alert.get("evidence"):
            continue
        dst = _host(alert.get("dst_ip"))
        uid, src, t0, frame = _tls_lineage_fields(dst, alert.get("dst_port"), entries, certificates)
        if not uid and frame is None:
            continue
        alert["evidence"] = [
            EvidenceRef(
                source="zeek.ssl" if uid else "tshark.tls",
                uid=uid,
                frames=[frame] if frame is not None else [],
                t0=t0,
                t1=t0,
                src=src,
                dst=dst,
            ).to_dict()
        ]


def _ports_match(left: Any, right: Any) -> bool:
    if left in (None, "", 0, "0") or right in (None, "", 0, "0"):
        return True
    left_text = _port_text(left)
    right_text = _port_text(right)
    return left_text is not None and left_text == right_text


def _tls_lineage_fields(
    dst: str | None,
    port: Any,
    entries: list[Any],
    certificates: list[Any],
) -> tuple[str | None, str | None, float | None, int | None]:
    uid = None
    src = None
    t0 = None
    for entry in entries:
        if not isinstance(entry, dict) or _host(entry.get("dst")) != dst or not _ports_match(entry.get("port"), port):
            continue
        uid = clean_uid(entry.get("uid"))
        if not uid:
            continue
        src = _host(entry.get("src"))
        t0 = _float_or_none(entry.get("ts"))
        break
    frame = None
    for cert in certificates:
        if not isinstance(cert, dict):
            continue
        cert_dst = _host(cert.get("dst_ip"))
        server_ips = cert.get("server_ips") if isinstance(cert.get("server_ips"), list) else []
        if dst and cert_dst != dst and dst not in server_ips:
            continue
        number = cert.get("frame_number")
        if type(number) is int and number > 0:
            frame = number
            if t0 is None:
                t0 = _epoch_from_observed(cert.get("observed_at"))
            if src is None:
                src = _host(cert.get("client_ip"))
            break
    return uid, src, t0, frame


def _ip_clause(role: str, value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise LineageError(422, "invalid_address") from exc
    family = "ip" if address.version == 4 else "ipv6"
    return f"{family}.{role} == {address}"


def _time_literal(value: float) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise LineageError(422, "invalid_time")
    return format(float(value), ".6f")


def _display_filter(query: LineageQuery) -> str | None:
    if query.uid is not None and (query.log is None or clean_uid(query.uid) is None):
        raise LineageError(422, "invalid_uid")
    frames = sorted({frame for frame in query.frames or [] if type(frame) is int and frame > 0})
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
        clauses.append(f"frame.time_epoch >= {_time_literal(query.t0)}")
    if query.t1 is not None:
        clauses.append(f"frame.time_epoch <= {_time_literal(query.t1)}")
    if frames:
        return "frame.number in {" + " ".join(str(frame) for frame in frames) + "}"
    if not clauses:
        if query.uid and query.log:
            return None
        raise LineageError(422, "empty_filter")
    return " && ".join(clauses)


def build_lineage_filters(analysis: Any, query: LineageQuery) -> LineageFilterResponse:
    """Build tshark, jq, and zeek-cut commands from validated fields only."""
    display = _display_filter(query)
    name = Path(str(getattr(analysis, "pcap_path", "") or "")).name or "capture.pcap"
    tshark = None
    if display:
        tshark = f"tshark -r {shlex.quote(name)} -n -Y {shlex.quote(display)}"
    uid = clean_uid(query.uid) if query.uid else None
    jq = None
    zeek_cut = None
    if uid and query.log:
        jq = f"jq -c --arg uid {shlex.quote(uid)} 'select(.uid == $uid)' {shlex.quote(query.log)}"
        zeek_cut = f"zeek-cut uid id.orig_h id.orig_p id.resp_h id.resp_p ts < {shlex.quote(query.log)}"
    if tshark is None and jq is None:
        raise LineageError(422, "empty_filter")
    return LineageFilterResponse(filter=display, tshark=tshark, jq=jq, zeek_cut=zeek_cut)


def resolve_capture(analysis: Any) -> Path:
    """Stored capture path only: resolved regular file with a capture suffix."""
    raw = str(getattr(analysis, "pcap_path", "") or "")
    path = Path(raw)
    if path.suffix.lower() not in _CAPTURE_SUFFIXES:
        raise LineageError(422, "capture_not_exportable")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise LineageError(422, "capture_not_exportable") from exc
    if resolved.suffix.lower() not in _CAPTURE_SUFFIXES or not resolved.is_file():
        raise LineageError(422, "capture_not_exportable")
    return resolved


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _capture_sha256(analysis: Any, path: Path) -> str:
    stored = str(getattr(analysis, "pcap_hash", "") or "")
    if _SHA256_RE.fullmatch(stored):
        return stored.lower()
    return _sha256_file(path)


def _run_tshark(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
    if not tshark:
        raise LineageError(503, "tshark_not_found")
    argv, env = parser_command([tshark, *args])
    try:
        return subprocess.run(argv, env=env, capture_output=True, check=False, timeout=120)
    except subprocess.TimeoutExpired as exc:
        raise LineageError(422, "supporting_export_failed") from exc


def export_supporting_zip(analysis: Any, query: LineageQuery) -> Path:
    """Write ``supporting.pcapng`` plus ``manifest.json`` and return the zip path.

    The packet cap is ``-c``. Output over ``MAX_EXPORT_BYTES`` is deleted and
    reported as 413 so a truncated capture is never downloaded. The caller
    deletes the returned file's parent directory after the response is sent.
    """
    commands = build_lineage_filters(analysis, query)
    if not commands.filter:
        raise LineageError(422, "display_filter_required")
    capture = resolve_capture(analysis)
    max_bytes = MAX_EXPORT_BYTES
    max_packets = MAX_EXPORT_PACKETS
    workspace = Path(tempfile.mkdtemp(prefix="pcap-hunter-lineage-"))
    output = workspace / "supporting.pcapng"
    try:
        _run_tshark(
            ["-n", "-r", str(capture), "-Y", commands.filter, "-c", str(max_packets), "-F", "pcapng", "-w", str(output)]
        )
        if not output.is_file():
            raise LineageError(422, "supporting_export_failed")
        byte_count = output.stat().st_size
        if byte_count > max_bytes:
            output.unlink(missing_ok=True)
            raise LineageError(413, "supporting_pcap_too_large")
        counted = _run_tshark(["-n", "-r", str(output), "-T", "fields", "-e", "frame.number"])
        packet_count = len([line for line in counted.stdout.splitlines() if line.strip()])
        manifest = {
            "filter": commands.filter,
            "capture_sha256": _capture_sha256(analysis, capture),
            "packet_count": packet_count,
            "byte_count": byte_count,
            "truncated": packet_count >= max_packets,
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
        shutil.rmtree(workspace, ignore_errors=True)
        raise
