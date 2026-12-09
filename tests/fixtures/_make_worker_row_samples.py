"""Regenerate the two small captures for the worker's partial-evidence regression tests."""

from pathlib import Path

from _make_e2e_small import HTTP_RESPONSE, _Builder, build_packets
from scapy.all import DNS, PcapWriter


def write_samples(directory: Path) -> None:
    dns = [p for p in build_packets() if DNS in p]
    http = _Builder()
    for i, host in enumerate(("docs.example", "news.example")):
        request = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.4.0\r\n\r\n".encode("ascii")
        http.tcp_session(i + 1, f"192.0.2.{i + 1}", 41000 + i, 80, request, HTTP_RESPONSE)
    for name, packets in (("worker-dns.pcap", dns), ("worker-http.pcap", http.packets)):
        with PcapWriter(str(directory / name), endianness="<", linktype=1) as writer:
            writer.write(packets)


if __name__ == "__main__":
    write_samples(Path(__file__).parent)
