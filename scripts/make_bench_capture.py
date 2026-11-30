"""Write deterministic, synthetic Ethernet PCAPs for offline pipeline benchmarks.

The writer uses only the Python standard library and streams packets to disk. It
does not allocate the target capture size in memory. Addresses are private or
documentation-only and the certificate is a fixed synthetic test certificate.
"""

from __future__ import annotations

import argparse
import base64
import os
import random
import socket
import struct
from pathlib import Path

SIZES = {"10MB": 10 * 1024**2, "100MB": 100 * 1024**2, "1GB": 1024**3}
DEFAULT_SEED = 20261130
BASE_EPOCH = 1767225600
CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")
CERT_DER = base64.b64decode(
    "MIH+MIGxoAMCAQICBQC+78rOMAUGAytlcDAYMRYwFAYDVQQDDA1iZW5jaC5leGFtcGxlMB4XDTI0MDEwMTAwMDAwMFoX"
    "DTM0MDEwMTAwMDAwMFowGDEWMBQGA1UEAwwNYmVuY2guZXhhbXBsZTAqMAUGAytlcAMhAHm1Vi6P5lT5QHixEuipi6eQ"
    "H4U65pW+1+DjkQutBJZkoxwwGjAYBgNVHREEETAPgg1iZW5jaC5leGFtcGxlMAUGAytlcANBABVJ538qBxlNpfysXict"
    "wITJyHGt/zFUB9Me7bovLvOufii280taLp5P2XEFouMuxZEk0mrSvx6pgdwsc6NpKwQ="
)


def _checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4(src: str, dst: str, protocol: int, payload: bytes, ident: int) -> bytes:
    source, target = socket.inet_aton(src), socket.inet_aton(dst)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000, 64, protocol, 0, source, target
    )
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return SERVER_MAC + CLIENT_MAC + b"\x08\x00" + header + payload


def _ipv6(src: str, dst: str, protocol: int, payload: bytes) -> bytes:
    source, target = socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)
    header = struct.pack("!IHBB16s16s", 6 << 28, len(payload), protocol, 64, source, target)
    return SERVER_MAC + CLIENT_MAC + b"\x86\xdd" + header + payload


def _udp(src: str, dst: str, sport: int, dport: int, payload: bytes, ident: int = 0) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    if ":" in src:
        source, target = socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)
        pseudo = source + target + struct.pack("!I3xB", len(udp), 17)
        checksum = _checksum(pseudo + udp) or 0xFFFF
        return _ipv6(src, dst, 17, udp[:6] + struct.pack("!H", checksum) + payload)
    return _ipv4(src, dst, 17, udp, ident)


def _tcp(
    src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes, ident: int
) -> bytes:
    source, target = socket.inet_aton(src), socket.inet_aton(dst)
    header = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    pseudo = source + target + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    checksum = _checksum(pseudo + header + payload)
    header = header[:16] + struct.pack("!H", checksum) + header[18:]
    return _ipv4(src, dst, 6, header + payload, ident)


def _dns_name(name: str) -> bytes:
    return b"".join(bytes((len(part),)) + part.encode("ascii") for part in name.split(".")) + b"\x00"


def _dns_pair(name: str, answer: str, ident: int) -> tuple[bytes, bytes]:
    question = _dns_name(name) + struct.pack("!HH", 1, 1)
    query = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question
    resource = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(answer)
    response = struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + question + resource
    return query, response


def _tls_record(handshake_type: int, body: bytes) -> bytes:
    handshake = bytes((handshake_type,)) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def _tls_messages(rng: random.Random) -> tuple[bytes, bytes, bytes]:
    hostname = b"bench.example"
    sni = struct.pack("!H", len(hostname) + 3) + b"\x00" + struct.pack("!H", len(hostname)) + hostname
    extensions = (
        struct.pack("!HH", 0, len(sni))
        + sni
        + bytes.fromhex("000a000600040017001d")
        + bytes.fromhex("000b00020100")
        + bytes.fromhex("000d0006000404030807")
    )
    client = (
        b"\x03\x03"
        + rng.randbytes(32)
        + b"\x00"
        + b"\x00\x04\xc0\x2b\xc0\x2f"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    server = b"\x03\x03" + rng.randbytes(32) + b"\x00\xc0\x2b\x00\x00\x00"
    cert_list = len(CERT_DER).to_bytes(3, "big") + CERT_DER
    certificate = len(cert_list).to_bytes(3, "big") + cert_list
    return _tls_record(1, client), _tls_record(2, server), _tls_record(11, certificate)


def _tcp_session(
    packets: list[tuple[float, bytes]],
    start: float,
    server: str,
    sport: int,
    dport: int,
    payloads: list[tuple[bool, bytes]],
) -> None:
    client = "10.30.0.5"
    cseq, sseq = 1000 + sport * 10, 5000 + sport * 10
    ident = sport

    def add(offset: float, outbound: bool, flags: int, data: bytes = b"") -> None:
        nonlocal cseq, sseq, ident
        src, dst = (client, server) if outbound else (server, client)
        src_port, dst_port = (sport, dport) if outbound else (dport, sport)
        seq, ack = (cseq, sseq) if outbound else (sseq, cseq)
        packets.append((start + offset, _tcp(src, dst, src_port, dst_port, seq, ack, flags, data, ident)))
        ident += 1
        if flags & 0x02 or flags & 0x01:
            if outbound:
                cseq += 1
            else:
                sseq += 1
        if outbound:
            cseq += len(data)
        else:
            sseq += len(data)

    add(0.00, True, 0x02)
    add(0.01, False, 0x12)
    add(0.02, True, 0x10)
    for index, (outbound, data) in enumerate(payloads):
        add(0.03 + index * 0.02, outbound, 0x18, data)
        add(0.04 + index * 0.02, not outbound, 0x10)
    end = 0.04 + len(payloads) * 0.02
    add(end, True, 0x11)
    add(end + 0.01, False, 0x11)
    add(end + 0.02, True, 0x10)


def _prefix_packets(seed: int) -> tuple[list[tuple[float, bytes]], int]:
    rng = random.Random(seed)
    packets: list[tuple[float, bytes]] = []
    for index in range(80):
        label = (
            "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=56)) if index % 2 == 0 else f"host-{index}"
        )
        name = f"{label}.bench.example"
        query, response = _dns_pair(name, f"192.0.2.{index % 250 + 1}", index + 1)
        t = 0.5 * index
        packets.append((t, _udp("10.30.0.5", "10.30.0.53", 40000 + index, 53, query, index)))
        packets.append((t + 0.02, _udp("10.30.0.53", "10.30.0.5", 53, 40000 + index, response, index + 100)))

    for index in range(12):
        hello, server_hello, certificate = _tls_messages(rng)
        _tcp_session(
            packets,
            50.0 + index,
            f"198.51.100.{index + 1}",
            41000 + index,
            443,
            [(True, hello), (False, server_hello), (False, certificate)],
        )
    for index in range(12):
        body = f"synthetic response {index} ".encode() + rng.randbytes(192)
        request = f"GET /object/{index} HTTP/1.1\r\nHost: bench.example\r\nConnection: close\r\n\r\n".encode()
        response = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + body
        )
        _tcp_session(
            packets, 100.0 + index, f"192.0.2.{index + 1}", 42000 + index, 80, [(True, request), (False, response)]
        )
    for index in range(128):
        _tcp_session(packets, 200.0 + index, f"203.0.113.{index % 250 + 1}", 43000 + index, 8080, [])
    for index in range(12):
        packets.append((600.0 + index * 60, _udp("10.30.0.5", "203.0.113.200", 53000, 8443, b"beacon-ping", index)))
    for index in range(32):
        packets.append(
            (
                1350.0 + index,
                _udp(f"fd00::{index + 1}", f"2001:db8::{index + 1}", 54000 + index, 9000, rng.randbytes(80)),
            )
        )
    return sorted(packets, key=lambda item: item[0]), 80 + 12 + 12 + 128 + 1 + 32


def _filler_packets(seed: int) -> list[bytes]:
    rng = random.Random(seed ^ 0xA55A5AA5)
    payloads = [rng.randbytes(1024) for _ in range(16)]
    return [
        _udp(
            f"10.40.{index // 250}.{index % 250 + 1}",
            f"198.51.100.{index % 250 + 1}",
            20000 + index,
            30000 + index,
            payloads[index % len(payloads)],
            index,
        )
        for index in range(256)
    ]


def write_capture(output: Path, *, size_bytes: int, seed: int = DEFAULT_SEED) -> dict[str, int]:
    """Write an exact-size classic PCAP using a bounded number of packet templates."""
    output = Path(output).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)
    prefix, prefix_flows = _prefix_packets(seed)
    filler = _filler_packets(seed)
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    prefix_bytes = len(header) + sum(16 + len(packet) for _, packet in prefix)
    if size_bytes < prefix_bytes + 58:
        raise ValueError(f"size_bytes must be at least {prefix_bytes + 58}")
    temp = output.with_name(f".{output.name}.{os.getpid()}.tmp")
    packet_count = 0
    try:
        with temp.open("wb", buffering=1024 * 1024) as file:
            file.write(header)

            def write_frame(offset: float, packet: bytes) -> None:
                nonlocal packet_count
                timestamp = BASE_EPOCH + offset
                seconds = int(timestamp)
                micros = round((timestamp - seconds) * 1_000_000)
                file.write(struct.pack("<IIII", seconds, micros, len(packet), len(packet)))
                file.write(packet)
                packet_count += 1

            for offset, packet in prefix:
                write_frame(offset, packet)
            remaining = size_bytes - prefix_bytes
            index = 0
            full_record = 16 + len(filler[0])
            while remaining > full_record:
                if remaining - full_record < 58:
                    break
                write_frame(1500.0 + index * 0.001, filler[index % len(filler)])
                remaining -= full_record
                index += 1
            if remaining > full_record:
                first_payload_size = remaining - 116
                first = _udp("10.40.0.1", "198.51.100.1", 20000, 30000, bytes(first_payload_size), index)
                write_frame(1500.0 + index * 0.001, first)
                # The final small packet below makes the exact target length.
                remaining = 58
                index += 1
            payload_size = remaining - 58
            last = _udp("10.40.0.1", "198.51.100.1", 20000, 30000, bytes(payload_size), index)
            write_frame(1500.0 + index * 0.001, last)
        if temp.stat().st_size != size_bytes:
            raise RuntimeError(f"capture size mismatch: {temp.stat().st_size} != {size_bytes}")
        os.replace(temp, output)
    finally:
        temp.unlink(missing_ok=True)
    return {"bytes": size_bytes, "packets": packet_count, "flows": prefix_flows + len(filler)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size", choices=SIZES, required=True)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--cache-dir", type=Path, default=Path("~/.cache/pcap-hunter-bench"))
    parser.add_argument("--out", type=Path, help="PCAP path (default: cache directory)")
    args = parser.parse_args()
    output = args.out or args.cache_dir.expanduser() / f"bench-v1-{args.size}-seed{args.seed}.pcap"
    stats = write_capture(output, size_bytes=SIZES[args.size], seed=args.seed)
    print(f"{output}: {stats['bytes']} bytes, {stats['packets']} packets, {stats['flows']} flow templates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
