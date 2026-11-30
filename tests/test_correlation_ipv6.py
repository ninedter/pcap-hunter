"""Public IPv6 belongs in correlation; non-global IPv6 does not."""

from __future__ import annotations

from app.analysis.correlation import correlate_indicators

GLOBAL_V6 = "2001:4860:4860::8888"
GLOBAL_V4 = "8.8.8.8"
MAPPED_PUBLIC = "::ffff:8.8.8.8"
ULA = "fd00::1"
LINK_LOCAL = "fe80::1"
DOCUMENTATION = "2001:db8::1"
MAPPED_PRIVATE = "::ffff:10.0.0.1"


def _flow(src: str, dst: str) -> dict:
    """Flow dict in the shape parse_pcap_pyshark produces."""
    return {
        "src": src,
        "dst": dst,
        "sport": "50000",
        "dport": "443",
        "proto": "tls",
        "count": 12,
        "bytes": 1440,
        "first_ts": 1700000000.0,
        "last_ts": 1700000012.0,
        "pkt_times": [1700000000.0, 1700000006.0, 1700000012.0],
        "pkt_lens": [120, 120, 120],
        "mac_src": "aa:bb:cc:dd:ee:01",
        "mac_dst": "aa:bb:cc:dd:ee:02",
    }


def test_correlation_keeps_global_ipv6_and_drops_non_global():
    candidates = [GLOBAL_V6, GLOBAL_V4, MAPPED_PUBLIC, ULA, LINK_LOCAL, DOCUMENTATION, MAPPED_PRIVATE]
    features = {
        "flows": [_flow("10.0.0.5", GLOBAL_V6), _flow("10.0.0.5", GLOBAL_V4)],
        "artifacts": {
            "ips": candidates,
            "domains": [],
            "urls": [],
            "hashes": [],
            "ja3": [],
            "macs": [],
        },
    }
    # Same reputation signal on every address, so a missing row is the IP filter.
    osint = {"ips": {ip: {"greynoise": {"classification": "malicious"}} for ip in candidates}, "domains": {}}

    results = correlate_indicators(features=features, osint=osint)
    found = {row.indicator for row in results}

    assert GLOBAL_V6 in found
    assert GLOBAL_V4 in found
    assert MAPPED_PUBLIC in found
    assert ULA not in found
    assert LINK_LOCAL not in found
    assert DOCUMENTATION not in found
    assert MAPPED_PRIVATE not in found
    global_v6 = next(row for row in results if row.indicator == GLOBAL_V6)
    assert global_v6.indicator_type == "ip"
    assert any(signal.name == "greynoise_malicious" for signal in global_v6.signals)
