"""Regenerate the two endpoint captures used by the process map browser smoke.

Run `python tests/fixtures/_make_process_pair.py` with the development dependencies.
Both endpoints see the same UDP datagrams. Each recorder adds its own process
records and flags the packets as inbound or outbound from its perspective.
"""

import struct
from pathlib import Path

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether


def block(kind: int, body: bytes) -> bytes:
    size = 12 + len(body)
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def option(code: int, data: bytes) -> bytes:
    return struct.pack("<HH", code, len(data)) + data + bytes(-len(data) % 4)


def capture(owners: list[tuple[int, str]], direction: int) -> bytes:
    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack("<HHI", 1, 0, 65535))
    for pid, name in owners:
        # Wireshark process information custom block (PEN 32622, subtype 3).
        process = struct.pack("<I", pid) + option(2, name.encode("ascii")) + bytes(4)
        data += block(0xBAD, struct.pack("<III", 32622, 3, len(process)) + process)
    for index, (pid, _) in enumerate(owners):
        packet = bytes(
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.1", dst="192.0.2.2")
            / UDP(sport=42000 + index, dport=43000 + index)
            / b"map fixture"
        )
        timestamp = 1_700_000_000_000_000 + index * 1000
        header = struct.pack("<IIIII", 0, timestamp >> 32, timestamp & 0xFFFFFFFF, len(packet), len(packet))
        options = option(2, struct.pack("<I", direction)) + option(8, struct.pack("<II", pid, 0)) + bytes(4)
        data += block(6, header + packet + bytes(-len(packet) % 4) + options)
    return data


if __name__ == "__main__":
    fixtures = Path(__file__).parent
    (fixtures / "map-client.pcapng").write_bytes(capture([(101, "sender"), (102, "monitor")], direction=2))
    (fixtures / "map-server.pcapng").write_bytes(capture([(201, "receiver"), (202, "collector")], direction=1))
