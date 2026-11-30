"""Generate a small, deterministic, synthetic detection corpus.

The records imitate Zeek JSON logs and the flow-feature object returned by
``parse_pcap_pyshark``. No packet captures, credentials, or personal data are used.
"""

from __future__ import annotations

import argparse
import hashlib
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
DETECTORS = (
    "beacon",
    "dga",
    "dns_tunnel",
    "fast_flux",
    "tls_cert_alerts",
    "ja3_malware",
    "exfil",
    "zeek_notice",
    "zeek_file_hash",
    "http_ip_host",
    "http_suspicious_ua",
    "http_periodic_post",
    "http_basic_auth",
)
HELD_OUT_IP = "93.184.216.35"
THEFT_IP = "93.184.216.36"
# Documentation ranges are not public indicators, so correlation would never
# score them. This address is a routable neighbor of the Fastly example already
# used as BENIGN_IP, which lets the monitoring case exercise the HTTP verdict.
MONITOR_IP = "151.101.1.70"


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


def _http(
    index: int,
    dst: str,
    *,
    method: str = "GET",
    host: str = "www.service.test",
    uri: str = "/",
    user_agent: str = "Mozilla/5.0 (compatible; SyntheticBrowser/1.0)",
    ts: float | None = None,
    username: str | None = None,
    status_code: int = 200,
    sport: int = 52000,
    dport: int = 80,
    request_body_len: int | None = None,
) -> dict:
    """One Zeek http.log JSON row. Passwords are never written."""
    row = {
        "ts": EPOCH if ts is None else ts,
        "uid": f"H{index:07d}",
        "id.orig_h": CLIENT,
        "id.orig_p": sport,
        "id.resp_h": dst,
        "id.resp_p": dport,
        "method": method,
        "host": host,
        "uri": uri,
        "user_agent": user_agent,
        "status_code": status_code,
    }
    if username is not None:
        row["username"] = username
    if request_body_len is not None:
        row["request_body_len"] = request_body_len
    return row


def _notice(index: int, note: str, src: str, dst: str, *, ts: float | None = None) -> dict:
    """One Zeek notice.log JSON row."""
    return {
        "ts": EPOCH if ts is None else ts,
        "uid": f"N{index:07d}",
        "note": note,
        "msg": note,
        "src": src,
        "dst": dst,
        "id.orig_h": src,
        "id.resp_h": dst,
        "proto": "tcp",
    }


def _file_row(fuid: str, payload: bytes, *, algorithms: tuple[str, ...] = ("sha256",)) -> tuple[dict, str]:
    """One files.log row and the preferred (sha256, else sha1, else md5) digest."""
    digests = {
        "md5": hashlib.md5(payload).hexdigest(),
        "sha1": hashlib.sha1(payload).hexdigest(),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    row = {
        "ts": EPOCH,
        "fuid": fuid,
        "conn_uids": ["Cfile000"],
        "tx_hosts": [CLIENT],
        "rx_hosts": [EXAMPLE_IP],
        "mime_type": "application/octet-stream",
        "source": "HTTP",
        "filename": f"{fuid}.bin",
    }
    for name, digest in digests.items():
        row[name] = digest if name in algorithms else "-"
    preferred = next(digests[name] for name in ("sha256", "sha1", "md5") if name in algorithms)
    return row, preferred


def _case(
    kind: str,
    name: str,
    description: str,
    *,
    flows: list[dict] | None = None,
    dns: list[dict] | None = None,
    ssl: list[dict] | None = None,
    http: list[dict] | None = None,
    notice: list[dict] | None = None,
    files: list[dict] | None = None,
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
    if notice:
        logs["notice.log"] = notice
    if files:
        logs["files.log"] = files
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
            limitations=[
                "A fixed 60s or 180s timer on port 443 is the same shape as a perfect C2 beacon. "
                "The web-port prior is 0.8, so those series stay above 0.7. Penalising them would "
                "hide the beacons the aggregation tests require."
            ],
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
                    "request_body_len": 47_500_000,
                }
            ],
            limitations=[
                "The synthetic deployment profile explicitly approves this Host and destination IP. "
                "The capture contains one successful POST at 48 MB. No password is stored in the fixture."
            ],
        )
    )

    cdn_dns = [
        _dns("assets.cdn.test", i, answers=["assets.edgekey.net", f"198.51.100.{(i % 16) + 1}"], ttl=30)
        for i in range(40)
    ]
    cases.append(
        _case(
            "benign",
            "noisy_cdn_dns",
            "Authorized CDN pool rotating answers with low TTL",
            dns=cdn_dns,
            limitations=[
                "The original low-TTL rotation is paired with a consistent synthetic CDN CNAME. "
                "Address reuse without the corroborating CNAME does not clear a strong alert."
            ],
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
            limitations=[
                "Five sessions over four days. The long window, not the packet count, is what "
                "clears the 0.5 consumer gate."
            ],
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

    cases.append(
        _case(
            "benign",
            "notice_capture_loss",
            "A capture-loss notice is operational, not a finding",
            notice=[_notice(0, "CaptureLoss::Too_Much_Loss", CLIENT, EXAMPLE_IP)],
            limitations=["Info and low notices stay on the analyzer result and are not corpus findings."],
        )
    )
    cases.append(
        _case(
            "malicious",
            "zeek_port_scan",
            "A repeated port-scan notice and a SQL-injection notice",
            notice=[
                _notice(0, "Scan::Port_Scan", CLIENT, EXAMPLE_IP, ts=EPOCH),
                _notice(1, "Scan::Port_Scan", CLIENT, EXAMPLE_IP, ts=EPOCH + 5),
                _notice(2, "HTTP::SQL_Injection_Attacker", CLIENT, EXAMPLE_IP, ts=EPOCH + 9),
            ],
            expected={
                "zeek_notice": [
                    {"note": "Scan::Port_Scan", "src": CLIENT, "dst": EXAMPLE_IP},
                    {"note": "HTTP::SQL_Injection_Attacker", "src": CLIENT, "dst": EXAMPLE_IP},
                ]
            },
        )
    )

    benign_file, benign_hash = _file_row("Fbenign", b"pcap-hunter-corpus-benign-file")
    cases.append(
        _case(
            "benign",
            "downloaded_file",
            "A transferred file whose only hash is a synthetic sha256",
            files=[benign_file],
            expected={"zeek_file_hash": [benign_hash]},
            limitations=["Extracting a benign file is a true positive for the hash detector, not a false positive."],
        )
    )
    malware_file, malware_hash = _file_row(
        "Fmalware", b"pcap-hunter-corpus-malicious-file", algorithms=("md5", "sha1", "sha256")
    )
    cases.append(
        _case(
            "malicious",
            "malware_upload",
            "A transferred file carrying md5, sha1, and sha256",
            files=[malware_file],
            expected={"zeek_file_hash": [malware_hash]},
            limitations=["The corpus identity is the preferred sha256. Export tests cover the other two algorithms."],
        )
    )

    browsing = [
        _http(i, BENIGN_IP, uri=f"/page{i}", ts=EPOCH + i * 17 + (i % 3) * 4.5, sport=53000 + i) for i in range(10)
    ]
    cases.append(
        _case(
            "benign",
            "web_browsing",
            "A short named-host browsing session with one ordinary user agent",
            http=browsing,
            limitations=["Fewer than 20 requests, so a unique agent is not rare."],
        )
    )

    cleartext = [_http(i, BENIGN_IP, uri=f"/page{i}", ts=EPOCH + i, sport=54000) for i in range(21)]
    cleartext.append(
        _http(
            30,
            "198.51.100.10",
            host="198.51.100.10",
            uri="/once",
            user_agent="curl/8.5.0",
            ts=EPOCH + 40,
            sport=54001,
        )
    )
    cleartext.extend(
        _http(
            40 + i,
            EXAMPLE_IP,
            method="POST",
            host=EXAMPLE_IP,
            uri="/gate",
            user_agent="curl/8.5.0",
            ts=EPOCH + 100 + i * 60,
            sport=54002,
        )
        for i in range(8)
    )
    cleartext.append(
        _http(
            50,
            BENIGN_IP,
            host="login.service.test",
            uri="/session",
            username="example-user",
            ts=EPOCH + 700,
            sport=54003,
        )
    )
    cases.append(
        _case(
            "malicious",
            "http_cleartext_c2",
            "Cleartext HTTP with an IP Host, a tooling agent, periodic posts, and Basic auth",
            http=cleartext,
            expected={
                "http_ip_host": [
                    {"src": CLIENT, "dst": "198.51.100.10", "host": "198.51.100.10"},
                    {"src": CLIENT, "dst": EXAMPLE_IP, "host": EXAMPLE_IP},
                ],
                "http_suspicious_ua": [
                    {"src": CLIENT, "dst": "198.51.100.10", "user_agent": "curl/8.5.0"},
                    {"src": CLIENT, "dst": EXAMPLE_IP, "user_agent": "curl/8.5.0"},
                ],
                "http_periodic_post": [{"src": CLIENT, "dst": EXAMPLE_IP, "host": EXAMPLE_IP, "uri": "/gate"}],
                "http_basic_auth": [{"src": CLIENT, "dst": BENIGN_IP, "host": "login.service.test"}],
            },
            limitations=[
                "The Basic username is the synthetic value example-user. The password field is omitted "
                "so the fixture contains no credential."
            ],
        )
    )

    # Held-out cases were specified from the pre-change scores. They are not
    # copies of polling_heartbeat, noisy_cdn_dns, or backup_upload.
    hourly_times = [EPOCH]
    for _ in range(7):
        hourly_times.append(hourly_times[-1] + 3600 + rng.uniform(-72, 72))
    cases.append(
        _case(
            "malicious",
            "heldout_hourly_beacon",
            "Eight hourly HTTPS check-ins on separate connections, jittered by about two percent",
            flows=[
                _flow(CLIENT, EXAMPLE_IP, 46000 + i, 443, [stamp, stamp + 0.02]) for i, stamp in enumerate(hourly_times)
            ],
            expected={"beacon": [{"src": CLIENT, "dst": EXAMPLE_IP, "port": 443}]},
            limitations=[
                "The interval is outside the 20s–5min fixed-timer band, so only the long-window scale applies."
            ],
        )
    )
    cases.append(
        _case(
            "benign",
            "heldout_stable_dns_pool",
            "Twenty-four answers rotating through six addresses at TTL 120",
            dns=[_dns("edge.cdn.test", i * 2, answers=[f"198.51.100.{(i % 6) + 1}"], ttl=120) for i in range(24)],
            limitations=["A reused six-address pool with TTL 120 lacks the strong address-count and low-TTL signals."],
        )
    )
    cases.append(
        _case(
            "malicious",
            "heldout_growing_flux",
            "Fourteen answers, each a new address, at TTL 90",
            dns=[_dns("node.flux.test", i * 8, answers=[f"203.0.113.{i + 1}"], ttl=90) for i in range(14)],
            expected={"fast_flux": ["node.flux.test"]},
            limitations=["TTL is 90, so this case stays positive without requiring TTL under 60."],
        )
    )
    cases.append(
        _case(
            "benign",
            "heldout_named_upload",
            "One successful PUT of 15 MB to a hostname on port 443",
            flows=[
                _flow(CLIENT, EXAMPLE_IP, 45001, 443, [EPOCH, EPOCH + 0.4, EPOCH + 1.2], total_bytes=15_000_000),
                _flow(EXAMPLE_IP, CLIENT, 443, 45001, [EPOCH + 0.2, EPOCH + 0.8], total_bytes=20_000),
            ],
            http=[
                _http(
                    0,
                    EXAMPLE_IP,
                    method="PUT",
                    host="sync.backup.test",
                    uri="/sync",
                    user_agent="SyntheticSync/2.0",
                    status_code=201,
                    sport=45001,
                    dport=443,
                    request_body_len=14_800_000,
                    ts=EPOCH,
                )
            ],
            limitations=["A separate exact Host and destination IP is approved in the synthetic deployment profile."],
        )
    )
    cases.append(
        _case(
            "malicious",
            "heldout_raw_upload",
            "Eight megabytes outbound with no HTTP log, so the named-upload shape does not apply",
            flows=[
                _flow(CLIENT, HELD_OUT_IP, 45010, 443, [EPOCH, EPOCH + 0.5, EPOCH + 1.1], total_bytes=8_000_000),
                _flow(HELD_OUT_IP, CLIENT, 443, 45010, [EPOCH + 0.3, EPOCH + 0.9], total_bytes=10_000),
            ],
            expected={"exfil": [{"src": CLIENT, "dst": HELD_OUT_IP}]},
            limitations=["8 MB is under the 10 MB volume bonus. The extreme ratio alone is the finding."],
        )
    )
    fixed_pool = [f"203.0.113.{i + 1}" for i in range(16)]
    fixed_dns = [_dns("pool.fixed.test", i, answers=fixed_pool[i * 2 : i * 2 + 2], ttl=30) for i in range(8)] + [
        _dns("pool.fixed.test", 8 + i, answers=fixed_pool[i * 2 : i * 2 + 2], ttl=30) for i in range(8)
    ]
    cases.append(
        _case(
            "malicious",
            "heldout_fixed_pool",
            "Sixteen addresses introduced in the first half and then repeated, at TTL 30",
            dns=fixed_dns,
            expected={"fast_flux": ["pool.fixed.test"]},
            limitations=[
                "Late novelty is zero and the TTL is inside the fast-flux band. The series stays "
                "positive because each address is seen about once, not reused across the responses."
            ],
        )
    )
    cases.append(
        _case(
            "malicious",
            "heldout_named_theft",
            "One successful 180MB POST to a hostname, above the named-upload tier",
            flows=[
                _flow(
                    CLIENT,
                    THEFT_IP,
                    45020,
                    443,
                    _bursty_times(rng, EPOCH, FLOW_SAMPLE_CAP),
                    lengths=[1500] * FLOW_SAMPLE_CAP,
                    count=120_000,
                    total_bytes=180_000_000,
                    last_ts=EPOCH + 20000,
                ),
                _flow(THEFT_IP, CLIENT, 443, 45020, _bursty_times(rng, EPOCH, 80), total_bytes=10_000),
            ],
            http=[
                _http(
                    0,
                    THEFT_IP,
                    method="POST",
                    host="drop.unknown.test",
                    uri="/put",
                    status_code=200,
                    sport=45020,
                )
            ],
            expected={"exfil": [{"src": CLIENT, "dst": THEFT_IP}]},
            limitations=["The destination is unapproved. Even an approved endpoint would be reviewed above 100 MB."],
        )
    )
    cases.append(
        _case(
            "benign",
            "heldout_monitoring_http",
            "Scheduled cleartext health checks: IP Host, curl, periodic POSTs, empty-user Basic",
            http=[
                _http(
                    i,
                    MONITOR_IP,
                    method="POST",
                    host=MONITOR_IP,
                    uri="/health",
                    user_agent="curl/8.5.0",
                    username="",
                    ts=EPOCH + i * 60,
                    sport=47000,
                )
                for i in range(20)
            ],
            expected={
                "http_ip_host": [{"src": CLIENT, "dst": MONITOR_IP, "host": MONITOR_IP}],
                "http_suspicious_ua": [{"src": CLIENT, "dst": MONITOR_IP, "user_agent": "curl/8.5.0"}],
                "http_periodic_post": [{"src": CLIENT, "dst": MONITOR_IP, "host": MONITOR_IP, "uri": "/health"}],
                "http_basic_auth": [{"src": CLIENT, "dst": MONITOR_IP, "host": MONITOR_IP}],
            },
            limitations=[
                "The four HTTP observations are real and are labelled. They share one request "
                "stream, so correlation must not call the host high without an independent signal. "
                "The Basic username is empty. The password field is omitted. The destination is a "
                "routable address because documentation ranges are not correlation candidates."
            ],
        )
    )

    cases.append(
        _case(
            "malicious",
            "heldout_48mb_named_theft",
            "One successful 48 MB upload to an unapproved HTTP destination",
            flows=[
                _flow(CLIENT, THEFT_IP, 45120, 80, [EPOCH, EPOCH + 1], total_bytes=48_000_000),
                _flow(THEFT_IP, CLIENT, 80, 45120, [EPOCH + 0.4, EPOCH + 0.8], total_bytes=10_000),
            ],
            http=[_http(0, THEFT_IP, method="POST", host="drop.unknown.test", uri="/archive", sport=45120)],
            expected={"exfil": [{"src": CLIENT, "dst": THEFT_IP}]},
            limitations=["Successful HTTP and a DNS-shaped Host provide no destination approval."],
        )
    )
    cases.append(
        _case(
            "malicious",
            "heldout_shared_destination_upload",
            "A 64-byte approved request and a separate 48 MB transfer to the same server IP",
            flows=[
                _flow(CLIENT, EXAMPLE_IP, 45121, 80, [EPOCH, EPOCH + 0.4], lengths=[350, 450]),
                _flow(EXAMPLE_IP, CLIENT, 80, 45121, [EPOCH + 0.2], lengths=[600]),
                _flow(CLIENT, EXAMPLE_IP, 45122, 80, [EPOCH, EPOCH + 1], total_bytes=48_000_000),
                _flow(EXAMPLE_IP, CLIENT, 80, 45122, [EPOCH + 0.5], total_bytes=10_000),
            ],
            http=[
                _http(
                    0,
                    EXAMPLE_IP,
                    method="POST",
                    host="backup.service.test",
                    uri="/health",
                    sport=45121,
                    request_body_len=64,
                )
            ],
            expected={"exfil": [{"src": CLIENT, "dst": EXAMPLE_IP}]},
            limitations=["The successful approved request and unexplained transfer have distinct TCP ports."],
        )
    )
    cases.append(
        _case(
            "malicious",
            "heldout_reused_small_flux_pool",
            "Eight low-TTL proxy addresses recycled across forty answers",
            dns=[
                _dns(
                    "relays.fixed.test",
                    i,
                    answers=[f"203.0.113.{(2 * i) % 8 + 1}", f"203.0.113.{(2 * i) % 8 + 2}"],
                    ttl=30,
                )
                for i in range(40)
            ],
            expected={"fast_flux": ["relays.fixed.test"]},
            limitations=["The pool is smaller than the many-address threshold and has no CDN alias."],
        )
    )
    cases.append(
        _case(
            "malicious",
            "heldout_reused_large_flux_pool",
            "Sixteen low-TTL proxy addresses recycled across thirty-two answers",
            dns=[
                _dns("relays.large.test", i, answers=fixed_pool[(2 * i) % 16 : (2 * i) % 16 + 2], ttl=30)
                for i in range(32)
            ],
            expected={"fast_flux": ["relays.large.test"]},
            limitations=["The same pool repeats four times with no CDN alias."],
        )
    )
    vhosts = ("alpha.sync.test", "beta.sync.test")
    cases.append(
        _case(
            "malicious",
            "heldout_http_virtual_hosts",
            "Two periodic POST streams share a proxy IP and URI",
            http=[
                _http(i, EXAMPLE_IP, method="POST", host=vhosts[i % 2], uri="/sync", ts=EPOCH + i * 30)
                for i in range(16)
            ],
            expected={
                "http_periodic_post": [
                    {"src": CLIENT, "dst": EXAMPLE_IP, "host": host, "uri": "/sync"} for host in vhosts
                ],
            },
            limitations=["Host is part of the identity even when URI and endpoint addresses are identical."],
        )
    )

    return cases


def generate(root: Path, seed: int = DEFAULT_SEED) -> list[Path]:
    """Write the complete corpus under ``root`` and return all generated paths."""
    root.mkdir(parents=True, exist_ok=True)
    default_profile = Path(__file__).resolve().parents[1] / "config" / "detection-profiles" / "default.yaml"
    profile_path = root / "detection-profile.yaml"
    profile_path.write_text(
        default_profile.read_text(encoding="utf-8").replace("name: default", "name: corpus")
        + yaml.safe_dump({"approved_uploads": {"backup.service.test": [EXAMPLE_IP], "sync.backup.test": [EXAMPLE_IP]}}),
        encoding="utf-8",
    )
    written = [profile_path]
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
