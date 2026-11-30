"""Corpus-driven threshold changes for beacon, fast flux, and exfil.

The long-window beacon case, the recycled DNS pool, and the single named
upload were specified from the pre-change scores. A fixed short HTTPS timer
is asserted to stay at or above 0.7, which is why the polling false positives
are left in place.
"""

from __future__ import annotations

from app.analysis.flow_analysis import detect_flow_asymmetry
from app.pipeline.beacon import rank_beaconing
from app.pipeline.dns_analysis import DNSRecord, detect_fast_flux

CLIENT = "10.17.0.5"
EXAMPLE_IP = "93.184.216.34"
EPOCH = 1_700_000_000.0


def _score(flows: list[dict]) -> float:
    frame = rank_beaconing(flows, top_n=5)
    assert len(frame) == 1
    return float(frame.iloc[0]["score"])


def test_five_daily_https_connections_clear_the_consumer_gate():
    flows = [
        {
            "src": CLIENT,
            "dst": EXAMPLE_IP,
            "sport": str(42000 + i),
            "dport": "443",
            "proto": "tcp",
            "count": 2,
            "first_ts": EPOCH + i * 86400,
            "last_ts": EPOCH + i * 86400 + 0.03,
            "pkt_times": [EPOCH + i * 86400, EPOCH + i * 86400 + 0.03],
            "pkt_lens": [120, 120],
        }
        for i in range(5)
    ]
    assert _score(flows) > 0.5


def test_perfect_web_timer_stays_above_the_attack_gate():
    """A fixed 60s HTTPS series is also perfect C2. The web prior must leave it >= 0.7.

    The corpus polling false positives are this shape. A further fixed-timer
    penalty would hide the reconnecting beacon the aggregation tests lock in.
    """
    times = [EPOCH + i * 60 for i in range(24)]
    flow = {
        "src": CLIENT,
        "dst": EXAMPLE_IP,
        "sport": "41000",
        "dport": "443",
        "proto": "tcp",
        "pkt_times": times,
        "pkt_lens": [80] * len(times),
    }
    assert _score([flow]) >= 0.7


def test_recycled_pool_is_not_fast_flux_and_a_growing_set_still_is():
    def answers(domain: str, count: int, addresses) -> list[DNSRecord]:
        return [
            DNSRecord(
                ts=float(i),
                src=CLIENT,
                dst="10.17.0.1",
                query=domain,
                qtype="A",
                answers=[addresses(i)],
                ttls=[30],
            )
            for i in range(count)
        ]

    recycled = detect_fast_flux(
        answers("assets.cdn.test", 40, lambda i: f"198.51.100.{(i % 16) + 1}"),
        "assets.cdn.test",
    )
    growing = detect_fast_flux(
        answers("relay.flux.test", 16, lambda i: f"198.51.100.{i + 1}"),
        "relay.flux.test",
    )
    assert recycled.is_fast_flux is False
    assert "stable address pool" in recycled.reason
    assert growing.is_fast_flux is True


def _pair(dst: str, outbound: int) -> list[dict]:
    return [
        {"src": CLIENT, "dst": dst, "count": 3, "bytes": outbound, "pkt_lens": [120, 120, 120]},
        {"src": dst, "dst": CLIENT, "count": 2, "bytes": 10_000, "pkt_lens": [80, 80]},
    ]


def test_one_named_host_upload_is_not_suspicious_and_a_raw_upload_is():
    http = [
        {
            "id.orig_h": CLIENT,
            "id.resp_h": EXAMPLE_IP,
            "method": "POST",
            "host": "backup.service.test",
            "status_code": 200,
            "uri": "/archive",
            "user_agent": "SyntheticBackup/1.0",
        }
    ]
    named = detect_flow_asymmetry(_pair(EXAMPLE_IP, 48_000_000), http_rows=http)
    assert named[0].is_suspicious is False
    assert "single named-host upload" in named[0].reason

    raw = detect_flow_asymmetry(_pair("93.184.216.35", 8_000_000))
    assert raw[0].is_suspicious is True

    repeated = http + [dict(http[0], uri="/again")]
    assert detect_flow_asymmetry(_pair(EXAMPLE_IP, 48_000_000), http_rows=repeated)[0].is_suspicious is True

    literal = [dict(http[0], host=EXAMPLE_IP)]
    assert detect_flow_asymmetry(_pair(EXAMPLE_IP, 48_000_000), http_rows=literal)[0].is_suspicious is True
