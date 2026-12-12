"""Generate the synthetic endpoint pair for the process-feature screenshots.

Run from the repository root to regenerate both files:

    python tests/fixtures/_make_docs_process_pair.py

The two captures are ``docs-workstation.pcapng`` and ``docs-server.pcapng``. Their
file names are the machine labels shown in the README images, which are taken in
normal view, so every value is synthetic:

* Addresses are RFC 5737 only: workstation ``192.0.2.10``, server ``192.0.2.20`` and
  one extra peer ``198.51.100.30`` that only the workstation talks to. MACs are
  ``02:00:00:00:00:10`` (workstation), ``02:00:00:00:00:20`` (server) and
  ``02:00:00:00:00:01``, the workstation's next hop towards the extra peer.
* There are no host names, URLs, user names, command lines or paths. Payloads are
  opaque filler bytes.
* Timestamps start at ``1767225600`` (2026-01-01T00:00:00Z), the base of
  ``docs_tour.pcap``.

Each file carries Wireshark process information custom blocks (PEN 32622, subtype 3)
with a PID, a name (option 2) and a start time (option 9, nanoseconds, before the
first packet) and nothing else. Every packet names its candidate processes with
the PID option (code 8) and its direction with the flags option (code 2): outbound
on the sender, inbound on the receiver. Packets between the two hosts are
byte-identical in both files.

Workstation processes: ``sync-agent`` 4120, ``browser`` 4388 and 4391 (two instances
of one name), ``mail-client`` 4502 and ``updater`` 4610. Server processes:
``api-server`` 812, ``db-proxy`` 845 and ``metrics`` 871.

Traffic and what it is for:

* ``sync-agent`` sends 24 UDP check-ins, 60 s apart, to ``198.51.100.30:40400``. Only
  ``sync-agent`` is recorded on those frames, so the beacon finding names it as the
  sole candidate.
* ``sync-agent`` then pushes one TCP upload to the server's ``api-server`` on 8443.
  The upload segments are large send-offload frames recorded with a 96-byte snap
  length, so the captures stay small while the frame lengths add up to more than
  1 MB. That gives a second finding family (outbound traffic asymmetry) on the same
  process. It goes to a different peer than the check-ins on purpose: asymmetry
  cites every flow of its address pair, and two findings only corroborate a process
  (**Related by process**) when their cited frames do not overlap.
* Two ``browser`` instances and ``updater`` talk HTTPS-shaped TCP to the server's
  ``api-server`` on 443, and ``updater`` sends one UDP datagram to the server's
  ``metrics`` on 8125. ``mail-client`` talks to the extra peer on 993.
* Shared candidates: the first ``browser`` SYN names both browser PIDs, and the
  server's eight frames of the second ``browser`` connection (frames 13 to 20 of
  ``docs-server.pcapng``) name both ``api-server`` and ``db-proxy``.
* Unannotated frames: the final ACK of every TCP connection carries no process,
  because the socket has already closed.

Only the Python standard library is used, and the output is deterministic.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import NamedTuple

EPOCH = 1_767_225_600
WORKSTATION = "192.0.2.10"
SERVER = "192.0.2.20"
PEER = "198.51.100.30"
ALLOWED_ADDRESSES = frozenset({WORKSTATION, SERVER, PEER})
MAC_WORKSTATION = "02:00:00:00:00:10"
MAC_SERVER = "02:00:00:00:00:20"
MAC_GATEWAY = "02:00:00:00:00:01"
SNAP = 96  # captured bytes of each upload segment

WORKSTATION_PROCESSES = (
    (4120, "sync-agent", EPOCH - 7200),
    (4388, "browser", EPOCH - 3000),
    (4391, "browser", EPOCH - 2940),
    (4502, "mail-client", EPOCH - 5400),
    (4610, "updater", EPOCH - 600),
)
SERVER_PROCESSES = (
    (812, "api-server", EPOCH - 86400),
    (845, "db-proxy", EPOCH - 86380),
    (871, "metrics", EPOCH - 86360),
)

INBOUND, OUTBOUND = 1, 2
TCP_FIN, TCP_SYN, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x08, 0x10


class Frame(NamedTuple):
    """One packet and how each recorder saw it."""

    time_us: int
    data: bytes  # full frame as sent on the wire
    caplen: int
    sender: str
    owners: dict[str, tuple[int, ...]]  # recorder address -> PIDs


def _mac(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def _ip(text: str) -> bytes:
    return bytes(int(part) for part in text.split("."))


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _filler(size: int, seed: int) -> bytes:
    return bytes((seed * 131 + index * 37) & 0xFF for index in range(size))


class _Builder:
    def __init__(self) -> None:
        self.frames: list[Frame] = []
        self.ident = 0x1000

    def _packet(self, src: str, dst: str, proto: int, l4: bytes) -> bytes:
        self.ident += 1
        fields = (0x45, 0, 20 + len(l4), self.ident, 0x4000, 64, proto, 0, _ip(src), _ip(dst))
        header = struct.pack(">BBHHHBBH4s4s", *fields)
        header = header[:10] + struct.pack(">H", _checksum(header)) + header[12:]
        if src == WORKSTATION:
            macs = _mac(MAC_SERVER if dst == SERVER else MAC_GATEWAY) + _mac(MAC_WORKSTATION)
        elif src == SERVER:
            macs = _mac(MAC_WORKSTATION) + _mac(MAC_SERVER)
        else:
            macs = _mac(MAC_WORKSTATION) + _mac(MAC_GATEWAY)
        return macs + b"\x08\x00" + header + l4

    def _l4(self, src: str, dst: str, proto: int, segment: bytes) -> bytes:
        pseudo = _ip(src) + _ip(dst) + struct.pack(">BBH", 0, proto, len(segment))
        offset = 16 if proto == 6 else 6
        return segment[:offset] + struct.pack(">H", _checksum(pseudo + segment)) + segment[offset + 2 :]

    def add(self, time_s: float, data: bytes, sender: str, owners: dict[str, tuple[int, ...]], caplen=None) -> None:
        self.frames.append(Frame(round(time_s * 1_000_000), data, caplen or len(data), sender, owners))

    def udp(self, time_s, src, sport, dst, dport, payload, owners):
        segment = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
        self.add(time_s, self._packet(src, dst, 17, self._l4(src, dst, 17, segment)), src, owners)

    def tcp(self, time_s, src, sport, dst, dport, seq, ack, flags, payload, owners, caplen=None):
        # A SYN carries MSS 1460, window scale 7 and SACK permitted, as real stacks do.
        extra = bytes.fromhex("020405b40103030701010402") if flags & TCP_SYN else b""
        header = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, (5 + len(extra) // 4) << 4, flags, 64240, 0, 0)
        segment = header + extra + payload
        self.add(time_s, self._packet(src, dst, 6, self._l4(src, dst, 6, segment)), src, owners, caplen)


def _session(b, start, client, cport, server, dport, exchanges, client_owner, server_owner, first_syn=None):
    """A complete TCP session: handshake, request/response pairs, orderly close.

    ``exchanges`` lists (request bytes, response bytes). The last ACK is unannotated.
    """
    c_seq, s_seq = 0x10000000 + cport * 977, 0x20000000 + cport * 613
    t = start
    both = {**client_owner, **server_owner}
    syn_owner = first_syn or both
    b.tcp(t, client, cport, server, dport, c_seq, 0, TCP_SYN, b"", {**syn_owner})
    c_seq += 1
    t += 0.012
    b.tcp(t, server, dport, client, cport, s_seq, c_seq, TCP_SYN | TCP_ACK, b"", both)
    s_seq += 1
    t += 0.0004
    b.tcp(t, client, cport, server, dport, c_seq, s_seq, TCP_ACK, b"", both)
    for index, (request, response) in enumerate(exchanges):
        t += 0.05
        payload = _filler(request, cport + index)
        b.tcp(t, client, cport, server, dport, c_seq, s_seq, TCP_PSH | TCP_ACK, payload, both)
        c_seq += request
        t += 0.03
        payload = _filler(response, dport + index)
        b.tcp(t, server, dport, client, cport, s_seq, c_seq, TCP_PSH | TCP_ACK, payload, both)
        s_seq += response
        t += 0.0005
        b.tcp(t, client, cport, server, dport, c_seq, s_seq, TCP_ACK, b"", both)
    t += 0.2
    b.tcp(t, client, cport, server, dport, c_seq, s_seq, TCP_FIN | TCP_ACK, b"", both)
    c_seq += 1
    t += 0.012
    b.tcp(t, server, dport, client, cport, s_seq, c_seq, TCP_FIN | TCP_ACK, b"", both)
    s_seq += 1
    t += 0.0004
    b.tcp(t, client, cport, server, dport, c_seq, s_seq, TCP_ACK, b"", {})


def _upload(b, start):
    """``sync-agent`` pushes 20 offload-sized segments to the server's 8443."""
    owner = {WORKSTATION: (4120,), SERVER: (812,)}
    peer, cport, dport, mss = SERVER, 51010, 8443, 60000 - 40
    c_seq, s_seq = 0x31000000, 0x41000000
    t = start
    b.tcp(t, WORKSTATION, cport, peer, dport, c_seq, 0, TCP_SYN, b"", owner)
    c_seq += 1
    t += 0.031
    b.tcp(t, peer, dport, WORKSTATION, cport, s_seq, c_seq, TCP_SYN | TCP_ACK, b"", owner)
    s_seq += 1
    t += 0.0003
    b.tcp(t, WORKSTATION, cport, peer, dport, c_seq, s_seq, TCP_ACK, b"", owner)
    # Uneven pacing and delayed ACKs, so the upload itself does not look periodic.
    acked_after = {1, 2, 5, 6, 10, 11, 15, 19}
    for index in range(20):
        t += 0.002 + (index * 7919 % 29) / 1000
        b.tcp(t, WORKSTATION, cport, peer, dport, c_seq, s_seq, TCP_ACK, _filler(mss, index), owner, caplen=SNAP)
        c_seq += mss
        if index in acked_after:
            t += 0.018 + (index * 104729 % 41) / 1000
            b.tcp(t, peer, dport, WORKSTATION, cport, s_seq, c_seq, TCP_ACK, b"", owner)
    t += 0.1
    b.tcp(t, WORKSTATION, cport, peer, dport, c_seq, s_seq, TCP_FIN | TCP_ACK, b"", owner)
    c_seq += 1
    t += 0.031
    b.tcp(t, peer, dport, WORKSTATION, cport, s_seq, c_seq, TCP_FIN | TCP_ACK, b"", owner)
    s_seq += 1
    t += 0.0003
    b.tcp(t, WORKSTATION, cport, peer, dport, c_seq, s_seq, TCP_ACK, b"", {})


def build_frames() -> list[Frame]:
    """Every packet of both captures, in time order."""
    b = _Builder()
    ws, srv = WORKSTATION, SERVER
    for index in range(24):
        b.udp(EPOCH + 60 * (index + 1), ws, 51000, PEER, 40400, _filler(48, index), {ws: (4120,)})
    _session(
        b,
        EPOCH + 95,
        ws,
        52000,
        srv,
        443,
        [(517, 1380), (412, 1210)],
        {ws: (4388,)},
        {srv: (812,)},
        first_syn={ws: (4388, 4391), srv: (812,)},
    )
    _session(b, EPOCH + 610, ws, 52001, srv, 443, [(498, 940)], {ws: (4391,)}, {srv: (812, 845)})
    _session(b, EPOCH + 905, ws, 52100, PEER, 993, [(120, 860), (64, 310)], {ws: (4502,)}, {})
    _session(b, EPOCH + 1210, ws, 52200, srv, 443, [(301, 1290)], {ws: (4610,)}, {srv: (812,)})
    b.udp(EPOCH + 1215, ws, 52210, srv, 8125, _filler(72, 9), {ws: (4610,), srv: (871,)})
    _upload(b, EPOCH + 1500)
    frames = sorted(b.frames, key=lambda frame: frame.time_us)
    assert len({frame.time_us for frame in frames}) == len(frames)
    return frames


def _block(kind: int, body: bytes) -> bytes:
    size = 12 + len(body)
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def _option(code: int, data: bytes) -> bytes:
    return struct.pack("<HH", code, len(data)) + data + bytes(-len(data) % 4)


def capture(address: str, processes, frames: list[Frame]) -> bytes:
    """One endpoint's pcapng: header, interface, process records, its own packets."""
    data = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += _block(1, struct.pack("<HHI", 1, 0, 65535))
    for pid, name, started in processes:
        record = struct.pack("<I", pid)
        record += _option(2, name.encode("ascii")) + _option(9, struct.pack("<Q", started * 10**9)) + bytes(4)
        data += _block(0xBAD, struct.pack("<III", 32622, 3, len(record)) + record)
    for frame in frames:
        if address not in (frame.sender, _addr(frame.data[30:34])):
            continue
        captured = frame.data[: frame.caplen]
        ts = frame.time_us
        header = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(captured), len(frame.data))
        direction = OUTBOUND if frame.sender == address else INBOUND
        options = _option(2, struct.pack("<I", direction))
        for pid in frame.owners.get(address, ()):
            options += _option(8, struct.pack("<II", pid, 0))
        data += _block(6, header + captured + bytes(-len(captured) % 4) + options + bytes(4))
    return data


def _addr(raw: bytes) -> str:
    return ".".join(str(part) for part in raw)


def build() -> dict[str, bytes]:
    """File name -> bytes for both captures."""
    frames = build_frames()
    return {
        "docs-workstation.pcapng": capture(WORKSTATION, WORKSTATION_PROCESSES, frames),
        "docs-server.pcapng": capture(SERVER, SERVER_PROCESSES, frames),
    }


if __name__ == "__main__":
    fixtures = Path(__file__).parent
    for name, content in build().items():
        (fixtures / name).write_bytes(content)
