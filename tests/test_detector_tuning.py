"""Corpus-driven threshold changes for beacon and fast flux.

The long-window beacon case and the recycled DNS pool were specified
from the pre-change scores. A fixed short HTTPS timer
is asserted to stay at or above 0.7, which is why the polling false positives
are left in place.
"""

from __future__ import annotations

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


def test_low_ttl_fixed_pool_stays_fast_flux_and_a_high_ttl_pool_does_not():
    """Late novelty is context. The penalty also requires the pool to be reused.

    A higher-TTL small pool or a consistent CDN alias corroborates reuse.
    The low-TTL bare address pool requires an alert.
    """

    def records(domain: str, rows: list[tuple[float, list[str], int]]) -> list[DNSRecord]:
        return [
            DNSRecord(ts=ts, src=CLIENT, dst="10.17.0.1", query=domain, qtype="A", answers=answers, ttls=[ttl])
            for ts, answers, ttl in rows
        ]

    fixed_rows = []
    pool = [f"203.0.113.{i + 1}" for i in range(16)]
    for i in range(8):
        fixed_rows.append((float(i), pool[i * 2 : i * 2 + 2], 30))
    for i in range(8):
        fixed_rows.append((float(8 + i), pool[i * 2 : i * 2 + 2], 30))
    fixed = detect_fast_flux(records("pool.flux.test", fixed_rows), "pool.flux.test")
    assert fixed.is_fast_flux is True
    assert "stable address pool" in fixed.reason

    stable_rows = [(float(i * 2), [f"198.51.100.{(i % 6) + 1}"], 120) for i in range(24)]
    stable = detect_fast_flux(records("edge.cdn.test", stable_rows), "edge.cdn.test")
    assert stable.is_fast_flux is False
    assert "address pool reused" in stable.reason

    cdn_rows = [(float(i), ["assets.edgekey.net", f"198.51.100.{(i % 16) + 1}"], 30) for i in range(40)]
    cdn = detect_fast_flux(records("assets.cdn.test", cdn_rows), "assets.cdn.test")
    assert cdn.is_fast_flux is False
    assert "address pool reused" in cdn.reason


def test_reused_low_ttl_fixed_pools_remain_fast_flux_without_cdn_evidence():
    for address_count in (8, 16):
        pool = [f"203.0.113.{i + 1}" for i in range(address_count)]
        for responses in (32, 40):
            records = [
                DNSRecord(
                    ts=float(i),
                    src=CLIENT,
                    dst="10.17.0.1",
                    query="pool.fixed.test",
                    qtype="A",
                    answers=pool[(i * 2) % address_count : (i * 2) % address_count + 2],
                    ttls=[30, 30],
                )
                for i in range(responses)
            ]
            assert detect_fast_flux(records, "pool.fixed.test").is_fast_flux
