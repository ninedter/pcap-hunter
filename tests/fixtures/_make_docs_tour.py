# WARNING — OFFLINE EGRESS POLICY ONLY:
# ``tests/fixtures/docs_tour.pcap`` uses real public anycast DNS resolver addresses
# (such as 8.8.8.8, 1.1.1.1 and 9.9.9.9) so the Dashboard world map has destinations
# to plot. It must ONLY be analysed with the ``offline`` egress policy (never with
# OSINT enrichment or reverse DNS enabled), or real outbound lookups will be sent.
"""Generate ``tests/fixtures/docs_tour.pcap`` deterministically.

WARNING — OFFLINE EGRESS POLICY ONLY: this capture uses real public resolver
addresses (such as 8.8.8.8, 1.1.1.1 and 9.9.9.9) so the Dashboard world map has
destinations to draw. It must only be analysed with the ``offline`` egress
policy (no OSINT enrichment and no reverse DNS).

Run once locally to regenerate the fixture if it's lost or needs to evolve:

    python tests/fixtures/_make_docs_tour.py

The committed ``docs_tour.pcap`` is the capture for the README screenshots. It is
fully synthetic and small enough to commit (168 packets, 56 flows, 3 RFC 1918
clients and 9 public resolver endpoints). Unlike ``e2e_small.pcap`` (whose
RFC 5737 documentation servers the bundled GeoIP data cannot place), every
server here is a well-known public anycast DNS resolver, so the Dashboard world
map has destinations to draw. Clients are RFC 1918 hosts, and the only names are
RFC 2606 example domains.

* 9 plain DNS (UDP 53) A exchanges (18 packets) for example domains to four resolvers
* 7 encrypted-DNS-shaped TCP sessions (70 packets) on ports 443 and 853 to seven
  resolver addresses, with zero-filled payloads (no real TLS)
* 40 TXT exchanges (80 packets) with long hex labels under example.net, two seconds
  apart (DNS-tunneling-shaped, so Findings, the Attack timeline and the ATT&CK
  hypotheses have something to show)

Every MAC, IP ID, DNS ID, TCP sequence number and timestamp is pinned, so
regenerating produces byte-identical output wherever and whenever it runs.

Pipeline and runtime tests must NOT import this module — they read the committed
file directly. Only ``tests/test_docs_tour_fixture.py`` loads it to verify that
the committed ``docs_tour.pcap`` has not drifted from this generator.
"""

from __future__ import annotations

import hashlib
import pathlib

import scapy.all as scapy

FIXTURE_PATH = pathlib.Path(__file__).parent / "docs_tour.pcap"
# Pinned epoch for deterministic record timestamps: 2026-01-01T00:00:00 UTC.
BASE_EPOCH = 1767225600

GATEWAY_MAC = "00:00:00:00:00:01"
CLIENTS = {
    "10.0.0.5": "00:00:00:00:00:10",
    "10.0.0.6": "00:00:00:00:00:11",
    "10.0.0.7": "00:00:00:00:00:12",
}
TUNNEL_CLIENT = "10.0.0.7"

# Well-known public anycast resolvers only (Google, Cloudflare, Quad9, OpenDNS, AdGuard).
PLAIN_DNS_RESOLVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"]
ENCRYPTED_DNS_SESSIONS = [
    # (client, resolver, port, request bytes, response bytes)
    ("10.0.0.5", "1.0.0.1", 443, 420, 1800),
    ("10.0.0.5", "8.8.4.4", 443, 380, 2400),
    ("10.0.0.6", "149.112.112.112", 443, 360, 1500),
    ("10.0.0.6", "94.140.14.14", 443, 300, 1200),
    ("10.0.0.6", "208.67.220.220", 443, 340, 900),
    ("10.0.0.5", "9.9.9.9", 853, 280, 1100),
    ("10.0.0.7", "1.1.1.1", 853, 260, 1300),
]
TUNNEL_RESOLVER = "8.8.8.8"
TUNNEL_DOMAIN = "example.net"
TUNNEL_QUERIES = 40

# DNS answers point at RFC 5737 documentation addresses; nothing connects to them.
DNS_ANSWERS = {
    "example.com": "192.0.2.10",
    "www.example.com": "192.0.2.10",
    "example.net": "192.0.2.30",
}


class _Builder:
    """Accumulates packets with pinned IP IDs and timestamps."""

    def __init__(self) -> None:
        self.packets: list = []
        self._ip_id = 1

    def add(self, offset: float, src: str, dst: str, l4) -> None:
        if src in CLIENTS:
            eth = scapy.Ether(src=CLIENTS[src], dst=GATEWAY_MAC)
        else:
            eth = scapy.Ether(src=GATEWAY_MAC, dst=CLIENTS[dst])
        pkt = eth / scapy.IP(src=src, dst=dst, id=self._ip_id, ttl=64, flags="DF") / l4
        self._ip_id = self._ip_id % 65535 + 1
        pkt.time = BASE_EPOCH + offset
        self.packets.append(pkt)

    def dns_exchange(self, offset: float, client: str, resolver: str, sport: int, dns_id: int, name: str) -> None:
        """Add one query and its answer."""
        question = scapy.DNSQR(qname=name, qtype="A")
        query = scapy.UDP(sport=sport, dport=53) / scapy.DNS(id=dns_id, rd=1, qd=question)
        answer = scapy.UDP(sport=53, dport=sport) / scapy.DNS(
            id=dns_id,
            qr=1,
            rd=1,
            ra=1,
            qd=question,
            an=scapy.DNSRR(rrname=name, type="A", ttl=300, rdata=DNS_ANSWERS[name]),
        )
        self.add(offset, client, resolver, query)
        self.add(offset + 0.02, resolver, client, answer)

    def txt_exchange(self, offset: float, client: str, resolver: str, sport: int, dns_id: int, name: str) -> None:
        """Add one TXT query and a short TXT answer."""
        question = scapy.DNSQR(qname=name, qtype="TXT")
        query = scapy.UDP(sport=sport, dport=53) / scapy.DNS(id=dns_id, rd=1, qd=question)
        answer = scapy.UDP(sport=53, dport=sport) / scapy.DNS(
            id=dns_id, qr=1, rd=1, ra=1, qd=question, an=scapy.DNSRR(rrname=name, type="TXT", ttl=0, rdata="ok")
        )
        self.add(offset, client, resolver, query)
        self.add(offset + 0.03, resolver, client, answer)

    def tcp_session(
        self, start: float, client: str, server: str, sport: int, dport: int, request: bytes, response: bytes
    ) -> None:
        """Add a complete TCP session: handshake, one request, one response, orderly close."""
        c_seq, s_seq = 1000, 5000
        step = 0.01

        def cli(i: int, flags: str, seq: int, ack: int, payload: bytes = b"") -> None:
            tcp = scapy.TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=65535)
            self.add(start + i * step, client, server, tcp / payload if payload else tcp)

        def srv(i: int, flags: str, seq: int, ack: int, payload: bytes = b"") -> None:
            tcp = scapy.TCP(sport=dport, dport=sport, flags=flags, seq=seq, ack=ack, window=65535)
            self.add(start + i * step, server, client, tcp / payload if payload else tcp)

        cli(0, "S", c_seq, 0)
        srv(1, "SA", s_seq, c_seq + 1)
        c_seq, s_seq = c_seq + 1, s_seq + 1
        cli(2, "A", c_seq, s_seq)
        cli(3, "PA", c_seq, s_seq, request)
        c_seq += len(request)
        srv(4, "A", s_seq, c_seq)
        srv(5, "PA", s_seq, c_seq, response)
        s_seq += len(response)
        cli(6, "A", c_seq, s_seq)
        cli(7, "FA", c_seq, s_seq)
        srv(8, "FA", s_seq, c_seq + 1)
        cli(9, "A", c_seq + 1, s_seq + 1)


def tunnel_name(n: int) -> str:
    """Return a long, hex-labelled TXT query name under the tunnel domain."""
    digest = hashlib.sha256(f"docs-tour-chunk-{n}".encode()).hexdigest()
    return f"{digest[:52]}.{n:04d}.{TUNNEL_DOMAIN}"


def build_packets() -> list:
    """Return the deterministic packet list, ordered by timestamp."""
    b = _Builder()

    # Plain DNS: each client asks a different resolver for each example name.
    dns_id = 0x2000
    for c, client in enumerate(CLIENTS):
        for n, name in enumerate(DNS_ANSWERS):
            resolver = PLAIN_DNS_RESOLVERS[(c + n) % len(PLAIN_DNS_RESOLVERS)]
            b.dns_exchange(c * 2.0 + n * 0.5, client, resolver, 40000 + c * 10 + n, dns_id, name)
            dns_id += 1

    # Encrypted-DNS-shaped sessions to resolver addresses.
    for n, (client, resolver, port, req_len, resp_len) in enumerate(ENCRYPTED_DNS_SESSIONS):
        b.tcp_session(10.0 + n * 20.0, client, resolver, 50000 + n, port, b"\x00" * req_len, b"\x00" * resp_len)

    # DNS-tunneling-shaped burst: long unique hex labels, TXT queries, 2 s apart.
    for n in range(TUNNEL_QUERIES):
        b.txt_exchange(200.0 + n * 2.0, TUNNEL_CLIENT, TUNNEL_RESOLVER, 52000 + n, 0x3000 + n, tunnel_name(n))

    return sorted(b.packets, key=lambda p: float(p.time))


def main() -> None:
    pkts = build_packets()
    scapy.wrpcap(str(FIXTURE_PATH), pkts)
    size = FIXTURE_PATH.stat().st_size
    print(f"wrote {FIXTURE_PATH} ({size} bytes, {len(pkts)} packets)")


if __name__ == "__main__":
    main()
