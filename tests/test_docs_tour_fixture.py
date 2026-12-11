"""Drift and safety-header tests for ``tests/fixtures/docs_tour.pcap``."""

from __future__ import annotations

import importlib.util
import ipaddress
import pathlib
import socket

import scapy.all as scapy

FIXTURE_DIR = pathlib.Path(__file__).resolve().parent / "fixtures"
GENERATOR_PATH = FIXTURE_DIR / "_make_docs_tour.py"
FIXTURE_PCAP = FIXTURE_DIR / "docs_tour.pcap"

EXPECTED_PACKETS = 168
EXPECTED_FLOWS = 56
EXPECTED_CLIENTS = {"10.0.0.5", "10.0.0.6", "10.0.0.7"}
EXPECTED_RESOLVERS = {
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
}


def _block_network(*_args, **_kwargs):
    raise AssertionError("network access is forbidden while verifying docs_tour.pcap")


def _load_generator():
    spec = importlib.util.spec_from_file_location("_make_docs_tour_check", GENERATOR_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_docs_tour_generator_warns_offline_egress_only():
    """The generator header must warn that the fixture uses real public resolvers and requires offline egress."""
    header = "\n".join(GENERATOR_PATH.read_text(encoding="utf-8").splitlines()[:35]).lower()
    assert "public" in header and "resolver" in header
    assert "offline" in header and "egress policy" in header


def test_docs_tour_pcap_matches_generator_without_network(tmp_path, monkeypatch):
    """Regenerating docs_tour.pcap offline reproduces the committed fixture byte-for-byte."""
    assert FIXTURE_PCAP.exists(), f"missing fixture: {FIXTURE_PCAP}"

    monkeypatch.setattr(socket, "getaddrinfo", _block_network)
    monkeypatch.setattr(socket, "gethostbyname", _block_network)
    monkeypatch.setattr(socket, "gethostbyaddr", _block_network)
    monkeypatch.setattr(socket, "create_connection", _block_network)
    monkeypatch.setattr(socket.socket, "connect", _block_network)
    monkeypatch.setattr(socket.socket, "connect_ex", _block_network)
    monkeypatch.setattr(socket.socket, "sendto", _block_network)

    generator = _load_generator()
    packets = generator.build_packets()

    out_pcap = tmp_path / "docs_tour.pcap"
    scapy.wrpcap(str(out_pcap), packets)

    assert out_pcap.read_bytes() == FIXTURE_PCAP.read_bytes(), (
        "tests/fixtures/docs_tour.pcap drifted from tests/fixtures/_make_docs_tour.py; "
        "regenerate with: python tests/fixtures/_make_docs_tour.py"
    )
    assert len(packets) == EXPECTED_PACKETS

    clients: set[str] = set()
    resolvers: set[str] = set()
    flows: set[tuple[str, str, int, str, int]] = set()
    for pkt in packets:
        ip = pkt[scapy.IP]
        if scapy.TCP in pkt:
            proto, sport, dport = "TCP", int(pkt[scapy.TCP].sport), int(pkt[scapy.TCP].dport)
        else:
            proto, sport, dport = "UDP", int(pkt[scapy.UDP].sport), int(pkt[scapy.UDP].dport)

        if ipaddress.ip_address(ip.src).is_private:
            clients.add(ip.src)
            resolvers.add(ip.dst)
            flows.add((proto, ip.src, sport, ip.dst, dport))
        else:
            clients.add(ip.dst)
            resolvers.add(ip.src)
            flows.add((proto, ip.dst, dport, ip.src, sport))

    assert clients == EXPECTED_CLIENTS
    assert resolvers == EXPECTED_RESOLVERS
    assert len(flows) == EXPECTED_FLOWS
