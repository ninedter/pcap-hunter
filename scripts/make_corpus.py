"""Generate a small, deterministic, synthetic detection corpus.

The records imitate Zeek JSON logs and the flow-feature object returned by
``parse_pcap_pyshark``. No packet captures, credentials, or personal data are used.
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

import yaml

DEFAULT_SEED = 20261130
EPOCH = 1_700_000_000.0
CLIENT = "10.17.0.5"
DNS_SERVER = "10.17.0.1"
EXAMPLE_IP = "93.184.216.34"
BENIGN_IP = "151.101.1.69"
SHARED_WINDOWS_JA3 = "72a589da586844d7f0818ce684948eea"
TRICKBOT_JA3 = "6734f37431670b3ab4292b8f60f29984"
COBALT_STRIKE_JA3S = "b742b407517bac9536a77a7b0fee28e9"
ORDINARY_JA3S = "3f4e5d6c7b8a9012a3b4c5d6e7f8091a"
UNKNOWN_JA3 = "0" * 32
FLOW_SAMPLE_CAP = 5000  # app.config.MAX_FLOW_SAMPLES at corpus creation
DETECTORS = ("beacon", "dga", "dns_tunnel", "fast_flux", "tls_cert_alerts", "ja3_malware", "exfil")


def _dns(query: str, index: int, *, qtype: str = "A", answers: list[str] | None = None, ttl: int = 300) -> dict:
    """One Zeek dns.log JSON row with its standard endpoint and answer fields."""
    return {
        "ts": EPOCH + index,
        "uid": f"D{index:07d}",
        "id.orig_h": CLIENT,
        "id.orig_p": 50000 + index % 1000,
        "id.resp_h": DNS_SERVER,
        "id.resp_p": 53,
        "proto": "udp",
        "trans_id": index % 65535,
        "query": query,
        "qclass": 1,
        "qclass_name": "C_INTERNET",
        "qtype": {"A": 1, "AAAA": 28, "TXT": 16, "NULL": 10}[qtype],
        "qtype_name": qtype,
        "rcode": 0 if answers else 3,
        "rcode_name": "NOERROR" if answers else "NXDOMAIN",
        "AA": False,
        "TC": False,
        "RD": True,
        "RA": True,
        "Z": 0,
        "answers": answers or [],
        "TTLs": [float(ttl)] * len(answers or []),
        "rejected": False,
    }


def _ssl(index: int, dst: str, *, name: str = "service.test", ja3: str = UNKNOWN_JA3, **extra: object) -> dict:
    """One Zeek ssl.log JSON row, including fields read by TLS and JA3 paths."""
    return {
        "ts": EPOCH + index,
        "uid": f"S{index:07d}",
        "id.orig_h": CLIENT,
        "id.orig_p": 51000 + index % 1000,
        "id.resp_h": dst,
        "id.resp_p": 443,
        "version": "TLSv12",
        "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "server_name": name,
        "resumed": False,
        "established": True,
        "ja3": ja3,
        **extra,
    }


def _flow(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    times: list[float],
    *,
    lengths: list[int] | None = None,
    count: int | None = None,
    total_bytes: int | None = None,
    last_ts: float | None = None,
    proto: str = "tcp",
) -> dict:
    """One production-shape ``parse_pcap_pyshark`` flow with sampled packets."""
    lengths = lengths or [120] * len(times)
    assert times and len(lengths) == len(times)
    count = count if count is not None else len(times)
    assert count == len(times) or (count > len(times) and len(times) == FLOW_SAMPLE_CAP)
    total_bytes = total_bytes if total_bytes is not None else sum(lengths)
    assert total_bytes >= sum(lengths)
    last_ts = last_ts if last_ts is not None else times[-1]
    assert last_ts >= times[-1]
    return {
        "src": src,
        "dst": dst,
        "sport": str(sport),
        "dport": str(dport),
        "proto": proto,
        "count": count,
        "bytes": total_bytes,
        "first_ts": times[0],
        "last_ts": last_ts,
        "pkt_times": times,
        "pkt_lens": lengths,
        "mac_src": "02:00:00:00:00:01",
        "mac_dst": "02:00:00:00:00:02",
    }


def _bursty_times(rng: random.Random, start: float, count: int) -> list[float]:
    """Sample irregular packet arrivals for bulk-transfer acknowledgements."""
    times = [start]
    for _ in range(count - 1):
        times.append(times[-1] + rng.expovariate(5.0))
    return times


def _features(flows: list[dict]) -> dict:
    """Complete feature object from the streaming TShark pass."""
    return {
        "flows": flows,
        "artifacts": {
            "ips": sorted({ip for flow in flows for ip in (flow["src"], flow["dst"])}),
            "domains": [],
            "urls": [],
            "hashes": [],
            "ja3": [],
            "macs": ["02:00:00:00:00:01", "02:00:00:00:00:02"] if flows else [],
        },
        "parse_stats": {
            "lines_read": sum(flow["count"] for flow in flows),
            "skipped_lines": 0,
            "packet_limit": 0,
            "limit_reached": False,
            "timed_out": False,
            "error": None,
        },
    }


def _conn(flow: dict, index: int) -> dict:
    return {
        "ts": flow["first_ts"],
        "uid": f"C{index:07d}",
        "id.orig_h": flow["src"],
        "id.orig_p": int(flow["sport"]),
        "id.resp_h": flow["dst"],
        "id.resp_p": int(flow["dport"]),
        "proto": "tcp" if flow["proto"] != "ntp" else "udp",
        "duration": flow["last_ts"] - flow["first_ts"],
        "orig_bytes": flow["bytes"],
        "resp_bytes": 0,
        "conn_state": "SF",
    }


def _case(
    kind: str,
    name: str,
    description: str,
    *,
    flows: list[dict] | None = None,
    dns: list[dict] | None = None,
    ssl: list[dict] | None = None,
    http: list[dict] | None = None,
    expected: dict[str, list] | None = None,
    limitations: list[str] | None = None,
) -> tuple[str, str, dict[str, object]]:
    labels = {
        "schema": 1,
        "description": description,
        "expected": {detector: (expected or {}).get(detector, []) for detector in DETECTORS},
        "limitations": limitations or [],
    }
    logs: dict[str, object] = {"flow_features.json": _features(flows or []), "labels.yaml": labels}
    if flows:
        logs["conn.log"] = [_conn(flow, i) for i, flow in enumerate(flows)]
    if dns:
        logs["dns.log"] = dns
    if ssl:
        logs["ssl.log"] = ssl
    if http:
        logs["http.log"] = http
    return kind, name, logs


def build_cases(seed: int = DEFAULT_SEED) -> list[tuple[str, str, dict[str, object]]]:
    """Build independently labelled cases using a local seeded PRNG."""
    rng = random.Random(seed)
    cases: list[tuple[str, str, dict[str, object]]] = []

    polling = [
        _flow(CLIENT, "129.6.15.28", 40001, 123, [EPOCH + i * 60 for i in range(24)], proto="ntp"),
        _flow(CLIENT, BENIGN_IP, 40002, 443, [EPOCH + i * 60 for i in range(24)]),
        _flow(CLIENT, EXAMPLE_IP, 40003, 443, [EPOCH + i * 180 for i in range(10)]),
    ]
    cases.append(
        _case(
            "benign",
            "polling_heartbeat",
            "NTP sync, periodic telemetry, and software update checks",
            flows=polling,
            dns=[_dns("telemetry.service.test", 0, answers=[BENIGN_IP])],
            limitations=["No approved-destination inventory is provided to the beacon scorer."],
        )
    )

    cases.append(
        _case(
            "benign",
            "windows_update_tls",
            "Ordinary Windows update-style TLS session with a shared client JA3 and non-C2 server JA3S",
            ssl=[
                _ssl(
                    0,
                    BENIGN_IP,
                    name="updates.service.test",
                    ja3=SHARED_WINDOWS_JA3,
                    ja3s=ORDINARY_JA3S,
                )
            ],
            limitations=[
                "The synthetic server JA3S represents an ordinary non-C2 response, not an observed vendor hash."
            ],
        )
    )

    cases.append(
        _case(
            "malicious",
            "windows_ja3_c2",
            "Shared Windows client JA3 paired with the Cobalt Strike server fingerprint",
            ssl=[
                _ssl(
                    0,
                    EXAMPLE_IP,
                    name="control.service.test",
                    ja3=SHARED_WINDOWS_JA3,
                    ja3s=COBALT_STRIKE_JA3S,
                )
            ],
            limitations=["The handshake pair is synthetic and exercises ATT&CK corroboration from ssl.log."],
        )
    )

    upload = [
        _flow(
            CLIENT,
            EXAMPLE_IP,
            40100,
            80,
            _bursty_times(rng, EPOCH, FLOW_SAMPLE_CAP),
            lengths=[1500] * FLOW_SAMPLE_CAP,
            count=32000,
            total_bytes=48_000_000,
            last_ts=EPOCH + 7000,
        ),
        _flow(EXAMPLE_IP, CLIENT, 80, 40100, _bursty_times(rng, EPOCH, 120), total_bytes=120_000),
    ]
    cases.append(
        _case(
            "benign",
            "backup_upload",
            "Authorized bulk backup with a small server acknowledgement",
            flows=upload,
            http=[
                {
                    "ts": EPOCH,
                    "uid": "C0000000",
                    "id.orig_h": CLIENT,
                    "id.orig_p": 40100,
                    "id.resp_h": EXAMPLE_IP,
                    "id.resp_p": 80,
                    "method": "POST",
                    "host": "backup.service.test",
                    "uri": "/archive",
                    "user_agent": "SyntheticBackup/1.0",
                    "status_code": 200,
                }
            ],
            limitations=["Authorization context is absent from flow asymmetry analysis."],
        )
    )

    cdn_dns = [_dns("assets.cdn.test", i, answers=[f"198.51.100.{(i % 16) + 1}"], ttl=30) for i in range(40)]
    cases.append(
        _case(
            "benign",
            "noisy_cdn_dns",
            "Authorized CDN pool rotating answers with low TTL",
            dns=cdn_dns,
            limitations=["The .test name is synthetic and has no real CDN allowlist entry."],
        )
    )

    cases.append(
        _case(
            "benign",
            "ipv6_traffic",
            "Ordinary IPv6 client traffic and AAAA lookup",
            flows=[_flow("fd00::5", "2001:4860:4860::8888", 40500, 443, [EPOCH, EPOCH + 0.1, EPOCH + 1.5])],
            dns=[_dns("ipv6.service.test", 0, qtype="AAAA", answers=["2001:db8::20"])],
            limitations=["IPv6 correlation coverage is outside these detector-level gates."],
        )
    )

    jitter = [EPOCH]
    for _ in range(29):
        jitter.append(jitter[-1] + 60 + rng.uniform(-5, 5))
    cases.append(
        _case(
            "malicious",
            "jittered_c2_beacon",
            "Thirty small HTTPS C2 check-ins with bounded timing jitter",
            flows=[_flow(CLIENT, EXAMPLE_IP, 41000, 443, jitter)],
            expected={"beacon": [{"src": CLIENT, "dst": EXAMPLE_IP, "port": 443}]},
        )
    )

    cases.append(
        _case(
            "malicious",
            "low_and_slow_beacon",
            "Five daily check-ins over separate TCP connections",
            flows=[
                _flow(CLIENT, EXAMPLE_IP, 42000 + i, 443, [EPOCH + i * 86400, EPOCH + i * 86400 + 0.03])
                for i in range(5)
            ],
            expected={"beacon": [{"src": CLIENT, "dst": EXAMPLE_IP, "port": 443}]},
            limitations=["Only five sessions are present; the current score may stay below the 0.5 consumer gate."],
        )
    )

    dga_domains = ["".join(rng.choice("bcdfghjklmnpqrstvwxyz") for _ in range(14)) + ".test" for _ in range(16)]
    cases.append(
        _case(
            "malicious",
            "dga_burst",
            "Sixteen generated NXDOMAIN queries in a burst",
            dns=[_dns(domain, i) for i, domain in enumerate(dga_domains)],
            expected={"dga": dga_domains},
            limitations=["Generated domains are ground truth even when a heuristic finds a pronounceable label."],
        )
    )

    tunnel_dns = []
    for i in range(36):
        payload = "".join(rng.choice("0123456789abcdef") for _ in range(52))
        tunnel_dns.append(_dns(f"{payload}.tunnel.test", i, qtype="TXT" if i % 4 else "NULL", answers=["ok"]))
    cases.append(
        _case(
            "malicious",
            "dns_tunnel",
            "Unique long encoded TXT and NULL subdomains",
            dns=tunnel_dns,
            expected={"dns_tunnel": ["tunnel.test"]},
            limitations=["NULL requests do not count in the detector's TXT ratio."],
        )
    )

    flux_dns = [_dns("relay.flux.test", i * 4, answers=[f"198.51.100.{i + 1}"], ttl=30) for i in range(16)]
    cases.append(
        _case(
            "malicious",
            "fast_flux",
            "Sixteen novel short-TTL answers for one domain in one minute",
            dns=flux_dns,
            expected={"fast_flux": ["relay.flux.test"]},
        )
    )

    bad_ssl = _ssl(
        0,
        EXAMPLE_IP,
        name="control.service.test",
        ja3=TRICKBOT_JA3,
        subject="CN=control.service.test",
        issuer="CN=control.service.test",
        not_valid_before="2020-01-01T00:00:00Z",
        not_valid_after="2021-01-01T00:00:00Z",
        validation_status="self signed; expired",
    )
    cases.append(
        _case(
            "malicious",
            "bad_cert_c2",
            "C2 endpoint with a self-signed expired certificate and unambiguous Trickbot JA3",
            ssl=[bad_ssl],
            expected={
                "tls_cert_alerts": [
                    {"dst_ip": EXAMPLE_IP, "type": "self_signed"},
                    {"dst_ip": EXAMPLE_IP, "type": "expired"},
                ],
                "ja3_malware": [{"src": CLIENT, "dst": EXAMPLE_IP, "ja3": TRICKBOT_JA3}],
            },
            limitations=["Zeek validation_status substitutes for certificate DER and does not test TShark extraction."],
        )
    )

    exfil_flows = [
        _flow(
            CLIENT,
            EXAMPLE_IP,
            43000,
            443,
            _bursty_times(rng, EPOCH, FLOW_SAMPLE_CAP),
            lengths=[1500] * FLOW_SAMPLE_CAP,
            count=80000,
            total_bytes=120_000_000,
            last_ts=EPOCH + 17000,
        ),
        _flow(EXAMPLE_IP, CLIENT, 443, 43000, _bursty_times(rng, EPOCH, 160), total_bytes=160_000),
    ]
    cases.append(
        _case(
            "malicious",
            "high_volume_exfil",
            "Large outbound transfer with little return traffic",
            flows=exfil_flows,
            expected={"exfil": [{"src": CLIENT, "dst": EXAMPLE_IP}]},
        )
    )

    noise_flows = [
        _flow(
            CLIENT,
            f"198.51.100.{i + 1}" if i < 240 else f"203.0.113.{i - 239}",
            44000 + i,
            443,
            [EPOCH + i, EPOCH + i + 0.03],
        )
        for i in range(260)
    ]
    late_flows = [*noise_flows, _flow(CLIENT, EXAMPLE_IP, 44999, 4444, [EPOCH + i * 60 for i in range(25)])]
    late_dns = [_dns(f"node{i}.updates.test", i, answers=[BENIGN_IP]) for i in range(300)]
    late_domain = "xkqjzvbnmwpl.test"
    late_dns.append(_dns(late_domain, 300))
    late_ssl = [_ssl(i, BENIGN_IP, name=f"node{i}.updates.test") for i in range(300)]
    late_ssl.append(_ssl(300, EXAMPLE_IP, name="control.service.test", ja3=TRICKBOT_JA3))
    cases.append(
        _case(
            "malicious",
            "late_critical_ioc",
            "Critical DGA, JA3, and beacon rows after 300 benign log rows and 260 benign flows",
            flows=late_flows,
            dns=late_dns,
            ssl=late_ssl,
            expected={
                "beacon": [{"src": CLIENT, "dst": EXAMPLE_IP, "port": 4444}],
                "dga": [late_domain],
                "ja3_malware": [{"src": CLIENT, "dst": EXAMPLE_IP, "ja3": TRICKBOT_JA3}],
            },
            limitations=[
                "Tests detector reachability beyond early samples, not UI payload rendering or packet lineage."
            ],
        )
    )

    return cases


def generate(root: Path, seed: int = DEFAULT_SEED) -> list[Path]:
    """Write the complete corpus under ``root`` and return all generated paths."""
    written: list[Path] = []
    for kind, name, files in build_cases(seed):
        case_dir = root / kind / name
        case_dir.mkdir(parents=True, exist_ok=True)
        for filename, payload in files.items():
            path = case_dir / filename
            if filename == "labels.yaml":
                path.write_text(yaml.safe_dump(payload, sort_keys=False, allow_unicode=True), encoding="utf-8")
            elif filename == "flow_features.json":
                path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            else:
                path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in payload), encoding="utf-8")
            written.append(path)
    return written


def main() -> None:
    """Generate fixtures; the seed is explicit for reproducible variants."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("tests/corpus"))
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()
    generate(args.output, args.seed)


if __name__ == "__main__":
    main()
