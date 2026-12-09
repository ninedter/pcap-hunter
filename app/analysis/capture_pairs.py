"""Compare packet bytes in two retained case captures, using their saved per-frame process evidence."""

from __future__ import annotations

import hashlib
import math
import os
import struct
from collections import defaultdict
from dataclasses import asdict, dataclass
from ipaddress import ip_address

from app.services.lineage import LineageError, open_contained_capture

MAX_BYTES = 64 * 1024 * 1024
MAX_FRAMES = 100_000
MAX_ROWS = 1000
MAX_EXAMPLES = 8
CLOCK_WINDOW = 2.0


def _packets(data):
    """Yield link type, original length and captured bytes in Wireshark frame order."""
    view = memoryview(data)
    offset = 0
    endian = ""
    interfaces = []
    # Reject unfamiliar block families rather than risk shifting the saved frame references.
    metadata = {4, 5, 10, 0x80000001, 0xBAD, 0x40000BAD}
    blocks = 0
    while offset < len(view):
        remaining = len(view) - offset
        if remaining < 12:
            raise ValueError
        if view[offset : offset + 4] == b"\x0a\x0d\x0d\x0a":
            order = bytes(view[offset + 8 : offset + 12])
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(order, "")
            interfaces = []
        if not endian:
            raise ValueError
        kind, size = struct.unpack_from(endian + "II", view, offset)
        if (
            size < 12
            or size % 4
            or size > remaining
            or struct.unpack_from(endian + "I", view, offset + size - 4)[0] != size
        ):
            raise ValueError
        body = view[offset + 8 : offset + size - 4]
        offset += size
        blocks += 1
        if blocks > 4 * MAX_FRAMES:
            raise LineageError(413, "Capture exceeds the comparison block limit.")
        if kind == 0x0A0D0D0A:
            if len(body) < 16 or struct.unpack_from(endian + "H", body, 4)[0] != 1:
                raise ValueError
        elif kind == 1:
            if len(body) < 8:
                raise ValueError
            interfaces.append(struct.unpack_from(endian + "H", body)[0])
        elif kind in (2, 6):
            iface = struct.unpack_from(endian + ("H" if kind == 2 else "I"), body)[0]
            cap, wire = struct.unpack_from(endian + "II", body, 12)
            if iface >= len(interfaces) or cap > wire or 20 + ((cap + 3) & ~3) > len(body):
                raise ValueError
            yield interfaces[iface], wire, body[20 : 20 + cap]
        elif kind not in metadata:
            raise ValueError


@dataclass(frozen=True)
class Owner:
    pid: int
    name: str | None
    start_time: str | None
    section: int | None
    interface: int | None


@dataclass
class Observation:
    number: int
    time: float
    wire: int
    endpoints: tuple
    transport: str
    owner: Owner | None
    uncertain: bool


def _observations(analysis):
    records = {}
    stats = (analysis.features or {}).get("parse_stats") or {}
    partial = not stats.get("scan_complete") or bool((stats.get("process_info") or {}).get("partial"))
    for flow in (analysis.features or {}).get("flows") or []:
        proto = flow.get("transport")
        if proto not in ("tcp", "udp"):
            continue
        try:
            ends = tuple((str(ip_address(flow[k])), int(flow[p])) for k, p in (("src", "sport"), ("dst", "dport")))
        except (KeyError, ValueError, TypeError):
            continue
        frames, times, lengths = (flow.get(key) or [] for key in ("frames", "pkt_times", "pkt_lens"))
        if len(frames) != len(times) or len(frames) != len(lengths):
            partial = True
            continue
        partial |= len(frames) != flow.get("count") or bool(flow.get("processes_truncated"))
        owners = {}
        for row in flow.get("processes", []):
            partial |= row.get("count", 0) > len(row.get("frames", [])) or "single_frames" not in row
            single = set(row.get("single_frames") or [])
            for n in row.get("frames", []):
                if n in single and n not in owners and row.get("pid") and row.get("role") == "native":
                    owners[n] = Owner(
                        row["pid"], row.get("name"), row.get("start_time"), row.get("section"), row.get("interface")
                    )
                else:
                    owners[n] = None
        for n, ts, wire in zip(frames, times, lengths, strict=True):
            if (
                not isinstance(n, int)
                or not 0 < n <= MAX_FRAMES
                or not isinstance(ts, (float, int))
                or not math.isfinite(ts)
            ):
                partial = True
                continue
            if n in records:
                raise LineageError(422, "Saved frame references conflict. Reanalyze this capture.")
            records[n] = Observation(n, ts, wire, ends, proto, owners.get(n), n in owners and owners[n] is None)
    return records, partial


def _index(analysis):
    with os.fdopen(open_contained_capture(analysis.pcap_path), "rb") as source:
        if os.fstat(source.fileno()).st_size > MAX_BYTES:
            raise LineageError(413, "Compare captures up to 64 MiB each.")
        data = source.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise LineageError(413, "Compare captures up to 64 MiB each.")
    if hashlib.sha256(data).hexdigest() != (analysis.pcap_hash or "").lower():
        raise LineageError(409, "The retained capture does not match its saved analysis.")
    records, partial = _observations(analysis)
    index = {}
    try:
        for n, (link, wire, packet) in enumerate(_packets(data), 1):
            if n > MAX_FRAMES:
                raise LineageError(413, "Compare captures up to 100,000 packets each.")
            key = (link, wire, hashlib.sha256(packet).digest())
            obs = records.get(n)
            if obs and obs.wire != wire:
                raise LineageError(409, "Saved frame lengths differ from the retained capture.")
            index[key] = None if key in index else obs
    except (ValueError, struct.error) as exc:
        raise LineageError(422, "Use a PCAPNG endpoint capture with supported packet blocks.") from exc
    return index, partial


def compare_capture_processes(left, right):
    if left.id == right.id or (left.pcap_hash or "").lower() == (right.pcap_hash or "").lower():
        raise LineageError(422, "Choose two different captures from separate endpoints.")
    a, partial_a = _index(left)
    b, partial_b = _index(right)
    groups = defaultdict(list)
    for fingerprint, x in a.items():
        y = b.get(fingerprint)
        if (
            not x
            or not y
            or abs(x.time - y.time) > CLOCK_WINDOW
            or (x.transport, x.endpoints) != (y.transport, y.endpoints)
        ):
            continue
        groups[(x.transport, tuple(sorted(x.endpoints)))].append((x, y))
    rows = []
    for (proto, ends), pairs in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0]))[:MAX_ROWS]:
        ranked = defaultdict(list)
        for x, y in pairs:
            rank = int(x.owner is not None) + int(y.owner is not None)
            ranked[rank].append((x, y))
        best = ranked[max(ranked)]
        samples = {}
        for x, y in best:
            identity = (x.owner, y.owner, x.uncertain, y.uncertain)
            if identity not in samples:
                samples[identity] = dict(
                    left=asdict(x.owner) if x.owner else None,
                    right=asdict(y.owner) if y.owner else None,
                    left_frame=x.number,
                    right_frame=y.number,
                    left_uncertain=x.uncertain,
                    right_uncertain=y.uncertain,
                )
        rows.append(
            dict(
                transport=proto.upper(),
                endpoints=[dict(ip=ip, port=port) for ip, port in ends],
                matched=len(pairs),
                paired=len(ranked.get(2, [])),
                examples=list(samples.values())[:MAX_EXAMPLES],
                examples_total=len(samples),
            )
        )
    return dict(
        left_sha256=left.pcap_hash.lower(),
        right_sha256=right.pcap_hash.lower(),
        paired_total=sum(any(x.owner and y.owner for x, y in pairs) for pairs in groups.values()),
        rows=rows,
        total=len(groups),
        matched=sum(map(len, groups.values())),
        partial=partial_a or partial_b,
        clock_window_seconds=CLOCK_WINDOW,
    )
