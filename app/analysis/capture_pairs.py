"""Compare packet bytes in two retained case captures, using their saved per-frame process evidence."""

from __future__ import annotations

import hashlib
import math
import os
import re
import struct
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from ipaddress import ip_address

from app.pipeline.frame_numbering import MAX_FRAME_NUMBER, read_saved
from app.services.lineage import LineageError, open_contained_capture

MAX_BYTES = 64 * 1024 * 1024
MAX_FRAMES = 100_000
MAX_ROWS = 1000
MAX_EXAMPLES = 8
MAX_VLAN_TAGS = 2  # Outer service tag and inner customer tag.
CLOCK_WINDOW = 2.0


def _epb_direction(options: memoryview, endian: str) -> int:
    """Use direction flags only when the entire option list is well formed.

    The list may end with opt_endofopt or simply fill the options area, which pcapng readers must accept.
    """
    offset = 0
    flags = None
    while offset + 4 <= len(options):
        code, size = struct.unpack_from(endian + "HH", options, offset)
        offset += 4
        if code == 0:
            if size != 0:
                return 0
            break
        padded = (size + 3) & ~3
        if offset + padded > len(options):
            return 0
        if code == 2:
            if size != 4 or flags is not None:
                return 0
            flags = struct.unpack_from(endian + "I", options, offset)[0] & 0x3
        offset += padded
    if offset != len(options) or flags is None:
        return 0
    return flags if flags in (1, 2) else 0


# Custom Blocks. TShark 4.2 and 4.6 number each one as a frame of its own. TShark 5.0 numbers
# each one except Wireshark's process-information blocks, which it reads into its process table.
CUSTOM_BLOCKS = (0xBAD, 0x40000BAD)
CUSTOM_BLOCK = "custom"
PROCESS_BLOCK = "process"
WIRESHARK_PEN = 32622
PROCESS_ENTRY = 3
_TSHARK_RELEASE = re.compile(r"TShark \(Wireshark\) (\d{1,4})\.(\d{1,4})\.(\d{1,4})(?= |\.?$)")


def _tshark_release(line) -> tuple[int, int, int] | None:
    """The release named by the first line of ``tshark --version``, or ``None`` for any other build."""
    found = _TSHARK_RELEASE.match(line) if isinstance(line, str) else None
    return (int(found[1]), int(found[2]), int(found[3])) if found else None


def _packets(data):
    """Yield link type, wire length, captured bytes and direction for each packet, in file order."""
    for block in _blocks(data):
        if isinstance(block, tuple):
            yield block


def _custom_block(body: memoryview, endian: str) -> str:
    """Tell a Wireshark process-information block from any other Custom Block.

    TShark 5.0 reads the first kind into its process table and gives it no frame number. That
    holds for a block with the Wireshark Foundation's PEN whose entry is the process-information
    type and fits a process ID within the block. The entry type and length are little-endian in
    every section. TShark 5.0 numbers every other Custom Block as a frame, or stops reading at a
    Wireshark block it cannot parse.
    """
    if len(body) < 12 or struct.unpack_from(endian + "I", body)[0] != WIRESHARK_PEN:
        return CUSTOM_BLOCK
    entry, length = struct.unpack_from("<II", body, 4)
    if entry != PROCESS_ENTRY or length < 4 or ((length + 3) & ~3) > len(body) - 12:
        return CUSTOM_BLOCK
    return PROCESS_BLOCK


def _blocks(data):
    """Yield each packet as in :func:`_packets`, and each Custom Block's kind, in file order."""
    view = memoryview(data)
    offset = 0
    endian = ""
    interfaces: list[tuple[int, int]] = []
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
            interfaces.append(struct.unpack_from(endian + "H2xI", body))
        elif kind in (2, 6):
            iface = struct.unpack_from(endian + ("H" if kind == 2 else "I"), body)[0]
            cap, wire = struct.unpack_from(endian + "II", body, 12)
            options_at = 20 + ((cap + 3) & ~3)
            if iface >= len(interfaces) or cap > wire or options_at > len(body):
                raise ValueError
            direction = _epb_direction(body[options_at:], endian) if kind == 6 else 0
            yield interfaces[iface][0], wire, body[20 : 20 + cap], direction
        elif kind == 3:  # Simple Packet Block uses the section's first interface and has no options.
            if not interfaces or len(body) < 4:
                raise ValueError
            link, snaplen = interfaces[0]
            wire = struct.unpack_from(endian + "I", body)[0]
            cap = min(wire, snaplen) if snaplen else wire
            if len(body) != 4 + ((cap + 3) & ~3):
                raise ValueError
            yield link, wire, body[4 : 4 + cap], 0
        elif kind in CUSTOM_BLOCKS:
            yield _custom_block(body, endian)
        elif kind not in metadata:
            raise ValueError


def _ethertype_ip_payload(proto: int, payload: memoryview) -> memoryview | None:
    """Unwrap up to two VLAN tags and an optional PPPoE session."""
    for _ in range(MAX_VLAN_TAGS):
        if proto not in (0x8100, 0x88A8):
            break
        if len(payload) < 4:
            return None
        proto = int.from_bytes(payload[2:4], "big")
        payload = payload[4:]

    if proto == 0x8864:
        if len(payload) < 8:
            return None
        version_type, code, length, ppp_proto = struct.unpack_from("!BB2xHH", payload)
        if version_type != 0x11 or code != 0 or length < 2 or ppp_proto not in (0x0021, 0x0057):
            return None
        version = 4 if ppp_proto == 0x0021 else 6
        # The length includes the PPP protocol, and excludes the PPPoE header and Ethernet padding.
        payload = payload[8 : 6 + length]
    elif proto in (0x0800, 0x86DD):
        version = 4 if proto == 0x0800 else 6
    else:
        return None
    return payload if payload and payload[0] >> 4 == version else None


def _ip_payload(link: int, packet: memoryview) -> memoryview | None:
    """Locate the IP header and check its version against the link-layer protocol."""
    if link == 101:  # raw IP, either version
        return packet
    if link in (228, 229):
        offset, version = 0, 4 if link == 228 else 6
    elif link in (0, 108):  # NULL uses host byte order, LOOP uses network byte order.
        offset = 4
        family = int.from_bytes(packet[:4], "big")
        if link == 0 and family > 255:
            family = int.from_bytes(packet[:4], "little")
        if family == 2:
            version = 4
        elif family in (10, 23, 24, 26, 28, 30):
            version = 6
        else:
            return None
    elif link in (1, 113, 276):  # Ethernet, Linux SLL and SLL2
        if link == 276:
            offset = 20
            proto = int.from_bytes(packet[:2], "big")
        else:
            offset = 14 if link == 1 else 16
            proto = int.from_bytes(packet[offset - 2 : offset], "big")
        return _ethertype_ip_payload(proto, packet[offset:])
    else:
        return None
    if len(packet) <= offset or packet[offset] >> 4 != version:
        return None
    return packet[offset:]


def _source_socket(link: int, packet: memoryview) -> tuple[str, int] | None:
    ip = _ip_payload(link, packet)
    if not ip:
        return None
    if ip[0] >> 4 == 4 and len(ip) >= 20:
        offset = (ip[0] & 0x0F) * 4
        if offset < 20 or int.from_bytes(ip[6:8], "big") & 0x1FFF:  # noninitial fragment
            return None
        # Host captures can have a zero IPv4 total length before segmentation offload.
        length = int.from_bytes(ip[2:4], "big") or len(ip)
        protocol, src = ip[9], ip[12:16]
    elif ip[0] >> 4 == 6 and len(ip) >= 40:
        offset = 40
        payload_length = int.from_bytes(ip[4:6], "big")
        length = offset + payload_length if payload_length else len(ip)
        protocol, src = ip[6], ip[8:24]
    else:
        return None
    if protocol not in (6, 17) or offset + 2 > min(len(ip), length):
        return None
    return str(ip_address(bytes(src))), int.from_bytes(ip[offset : offset + 2], "big")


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
    direction: int = 0
    source: tuple[str, int] | None = None


def _observations(analysis):
    records = {}
    ip_counts: Counter[str] = Counter()
    stats = (analysis.features or {}).get("parse_stats") or {}
    # Earlier revisions could save a packet-limited parse as complete. A reached limit is partial.
    partial = (
        not stats.get("scan_complete")
        or bool(stats.get("limit_reached"))
        or bool((stats.get("process_info") or {}).get("partial"))
    )
    for flow in (analysis.features or {}).get("flows") or []:
        try:
            src, dst = (str(ip_address(flow[k])) for k in ("src", "dst"))
        except (KeyError, ValueError, TypeError):
            continue
        ip_counts.update({src, dst})
        proto = flow.get("transport")
        if proto not in ("tcp", "udp"):
            continue
        try:
            ends = ((src, int(flow["sport"])), (dst, int(flow["dport"])))
        except (KeyError, ValueError, TypeError):
            continue
        frames, times, lengths = (flow.get(key) or [] for key in ("frames", "pkt_times", "pkt_lens"))
        if len(frames) != len(times) or len(frames) != len(lengths):
            partial = True
            continue
        partial |= len(frames) != flow.get("count") or bool(flow.get("processes_truncated"))
        owners: dict[int, Owner | None] = {}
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
                or not 0 < n <= MAX_FRAME_NUMBER
                or not isinstance(ts, (float, int))
                or not math.isfinite(ts)
            ):
                partial = True
                continue
            if n in records:
                raise LineageError(422, "Saved frame references conflict. Reanalyze this capture.")
            records[n] = Observation(n, ts, wire, ends, proto, owners.get(n), n in owners and owners[n] is None)
    return records, partial, ip_counts


def _index(analysis):
    with os.fdopen(open_contained_capture(analysis.pcap_path), "rb") as source:
        if os.fstat(source.fileno()).st_size > MAX_BYTES:
            raise LineageError(413, "Compare captures up to 64 MiB each.")
        data = source.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise LineageError(413, "Compare captures up to 64 MiB each.")
    if hashlib.sha256(data).hexdigest() != (analysis.pcap_hash or "").lower():
        raise LineageError(409, "The retained capture does not match its saved analysis.")
    records, partial, ip_counts = _observations(analysis)
    stats = (analysis.features or {}).get("parse_stats") or {}
    index = {}
    attached = set()
    try:
        numbered, unproven, strict = _numbered_packets(data, stats, _read_process_blocks(analysis))
        for n, (link, wire, packet, direction) in numbered:
            key = (link, wire, hashlib.sha256(packet).digest())
            obs = records.get(n) if n is not None else None
            if obs and obs.wire != wire:
                if strict:
                    raise LineageError(409, "Saved frame lengths differ from the retained capture.")
                obs = None
            if obs:
                obs.direction = direction
                obs.source = _source_socket(link, packet)
                attached.add(n)
            index[key] = None if key in index else obs
    except (ValueError, struct.error) as exc:
        raise LineageError(422, "Use a PCAPNG endpoint capture with supported packet blocks.") from exc
    # A saved frame that names no packet here cannot be checked, so coverage is partial.
    return index, partial or unproven or attached != records.keys(), ip_counts


def _read_process_blocks(analysis) -> bool:
    """Whether the saved analysis shows its TShark read process-information blocks without numbering them.

    TShark 5.0 does. TShark 4.2 and 4.6 number them as frames. Two saved facts must agree. The
    packet pass found TShark's own process fields, which arrived with that reader. And every
    TShark version in the ingest receipt, at least one, is a 5.0 release. The receipt's version is
    the job service's TShark, or the one an agent's parser named, so it alone does not prove which
    TShark read the capture. Later TShark releases are not assumed to behave the same.
    """
    features = analysis.features or {}
    if ((features.get("parse_stats") or {}).get("process_info") or {}).get("reader") != "available":
        return False
    receipt = (getattr(analysis, "session_artifacts", None) or {}).get("evidence_provenance")
    receipt = receipt if isinstance(receipt, dict) else {}
    lines = []
    for source in (receipt, receipt.get("parser_asserted")):
        versions = source.get("tool_versions") if isinstance(source, dict) else None
        if isinstance(versions, dict) and versions.get("tshark") is not None:
            lines.append(versions["tshark"])
    releases = [_tshark_release(line) for line in lines]
    return bool(releases) and all(release is not None and release[:2] == (5, 0) for release in releases)


def _numbered_packets(data, stats, read_process_blocks=False):
    """Pair each packet block with the frame number TShark gave it in the saved analysis.

    Returns ``(numbered, unproven, strict)``. ``numbered`` lists ``(frame number or None, packet)``
    in file order. ``None`` means no saved frame can be shown to refer to that packet. ``unproven``
    marks coverage partial. ``strict`` says a saved frame with another wire length is a conflict,
    not an unproven numbering.
    """
    packets: list[tuple[int, int, memoryview, int]] = []
    proven = None  # How many leading packets have a frame number that needs no recorded numbering.
    for block in _blocks(data):
        if isinstance(block, tuple):
            if len(packets) >= MAX_FRAMES:
                raise LineageError(413, "Compare captures up to 100,000 packets each.")
            packets.append(block)
        elif proven is None and not (block == PROCESS_BLOCK and read_process_blocks):
            # TShark may have numbered this Custom Block as a frame.
            proven = len(packets)
    if "frame_numbering" not in stats:
        # No numbering was recorded: the analysis is older, or its TShark lacked the field. Packets
        # count 1, 2, 3 until a Custom Block that TShark may have numbered. After it, a packet's
        # frame number cannot be proven, so it carries no saved frame.
        end = len(packets) if proven is None else proven
        withheld = end < len(packets)
        return [(n if n <= end else None, packet) for n, packet in enumerate(packets, 1)], withheld, not withheld
    saved = read_saved(stats["frame_numbering"])
    if saved is None:
        return [(None, packet) for packet in packets], True, True
    records, ranges = saved
    numbered: list[tuple[int | None, tuple]] = []
    number = 0
    at = 0
    for packet in packets:
        number += 1
        while at < len(ranges) and ranges[at][0] <= number:
            number = max(number, ranges[at][1] + 1)
            at += 1
        # Beyond the last record TShark read (a packet-limited or stopped scan), no frame is known.
        numbered.append((number if number <= records else None, packet))
    if sum(n is not None for n, _ in numbered) != records - sum(last - first + 1 for first, last in ranges):
        # TShark read a different number of packets from this file than its blocks hold.
        return [(None, packet) for packet in packets], True, True
    return numbered, False, True


def _attribute_sockets(ends, pairs, left_counts, right_counts):
    if ends[0] == ends[1]:
        return None, None
    votes = set()
    for left, right in pairs:
        for obs, source_is_left_local in ((left, left.direction == 2), (right, right.direction == 1)):
            if obs.direction in (1, 2) and obs.source in ends:
                i = ends.index(obs.source)
                votes.add(i if source_is_left_local else 1 - i)
    if len(votes) == 1:
        return votes.pop(), "direction"

    ip0, ip1 = ends[0][0], ends[1][0]
    if ip0 != ip1:
        a = left_counts[ip0] - left_counts[ip1]
        b = right_counts[ip0] - right_counts[ip1]
        if (a > 0 and b <= 0) or (a >= 0 and b < 0):
            return 0, "prominence"
        if (a < 0 and b >= 0) or (a <= 0 and b > 0):
            return 1, "prominence"
    return None, None


def compare_capture_processes(left, right):
    if left.id == right.id or (left.pcap_hash or "").lower() == (right.pcap_hash or "").lower():
        raise LineageError(422, "Choose two different captures from separate endpoints.")
    a, partial_a, left_counts = _index(left)
    b, partial_b, right_counts = _index(right)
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
        left_local, local_basis = _attribute_sockets(ends, pairs, left_counts, right_counts)
        rows.append(
            dict(
                transport=proto.upper(),
                endpoints=[dict(ip=ip, port=port) for ip, port in ends],
                left_local=left_local,
                local_basis=local_basis,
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
