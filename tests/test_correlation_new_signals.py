"""Correlation intake for fast-flux, http.log and Zeek notice findings.

The dicts below match the keys ``analyze_dns``, ``analyze_http`` and
``analyze_notices`` actually emit. Signals are CorrelationSignal instances.
"""

from __future__ import annotations

import pandas as pd
import pytest

from app.analysis.correlation import CorrelationSignal, correlate_indicators
from app.pipeline.http_analysis import analyze_http
from app.pipeline.zeek_notice import analyze_notices

EXAMPLE_IP = "93.184.216.34"


def _by_indicator(results):
    return {item.indicator: item for item in results}


def test_fast_flux_signal_uses_the_detection_dict_and_adds_the_domain():
    dns_analysis = {
        "fast_flux_detections": [
            {
                "domain": "relay.flux.test",
                "unique_ips": 16,
                "ip_changes": 15,
                "min_ttl": 30,
                "avg_ttl": 30.0,
                "time_window": 60.0,
                "score": 0.8,
                "is_fast_flux": True,
                "reason": "many addresses",
                "first_seen": 1.0,
            }
        ]
    }
    results = correlate_indicators(features={"artifacts": {"ips": [], "domains": []}}, dns_analysis=dns_analysis)
    found = _by_indicator(results)["relay.flux.test"]
    signal = next(item for item in found.signals if item.name == "fast_flux")
    assert isinstance(signal, CorrelationSignal)
    assert signal.score == 0.8
    assert signal.source == "dns"
    assert signal.value == 0.8


def test_fast_flux_ignores_a_detection_that_did_not_confirm():
    dns_analysis = {
        "fast_flux_detections": [
            {"domain": "cdn.example", "score": 0.2, "is_fast_flux": False},
        ]
    }
    results = correlate_indicators(
        features={"artifacts": {"ips": [], "domains": ["cdn.example"]}},
        dns_analysis=dns_analysis,
    )
    assert results == []


def test_http_and_notice_signals_attach_to_the_public_destination():
    http_analysis = {
        "ip_literal_hosts": [{"src": "10.17.0.5", "dst": EXAMPLE_IP, "host": EXAMPLE_IP}],
        "suspicious_user_agents": [
            {"src": "10.17.0.5", "dst": EXAMPLE_IP, "user_agent": "curl/8.5.0", "reason": "tooling"}
        ],
        "periodic_posts": [{"src": "10.17.0.5", "dst": EXAMPLE_IP, "uri": "/gate", "score": 0.58}],
        "basic_auth": [{"src": "10.17.0.5", "dst": EXAMPLE_IP, "host": "login.service.test"}],
    }
    notice_analysis = {
        "findings": [
            {
                "note": "Scan::Port_Scan",
                "severity": "high",
                "src": "10.17.0.5",
                "dst": EXAMPLE_IP,
            }
        ]
    }
    # Stored on features, the way the runner hands them to existing callers.
    features = {
        "artifacts": {"ips": [], "domains": []},
        "http_analysis": http_analysis,
        "notice_analysis": notice_analysis,
    }
    found = _by_indicator(correlate_indicators(features=features))
    ip = found[EXAMPLE_IP]
    names = {signal.name for signal in ip.signals}
    # The port scan's actor is the private source. The public destination is
    # the victim and must not inherit the notice score. The HTTP observations
    # are still attached, and on their own they stay below a high verdict.
    assert names == {"http_ip_host", "http_suspicious_ua", "http_periodic_post", "http_basic_auth"}
    assert all(isinstance(signal, CorrelationSignal) for signal in ip.signals)
    assert ip.verdict not in {"high", "critical"}
    assert ip.composite_score < 0.55
    domain = found["login.service.test"]
    assert domain.signals[0].name == "http_basic_auth"
    assert "10.17.0.5" not in found


def test_notice_roles_score_the_actor_or_the_victim_and_not_both():
    """Attacker notices stay on the originator. Certificate notices stay on the responder."""
    frame = pd.DataFrame(
        [
            {
                "ts": "10.0",
                "uid": "Nscan",
                "note": "Scan::Port_Scan",
                "src": "8.8.8.8",
                "dst": EXAMPLE_IP,
                "msg": "scan",
            },
            {
                "ts": "11.0",
                "uid": "Ncert",
                "note": "SSL::Invalid_Server_Cert",
                "src": "1.1.1.1",
                "dst": "9.9.9.9",
                "msg": "cert",
            },
            {
                "ts": "12.0",
                "uid": "Nproto",
                "note": "ProtocolDetector::Server_Found",
                "src": "8.8.4.4",
                "dst": "1.0.0.1",
                "msg": "server",
            },
        ]
    )
    notice = analyze_notices(frame)
    by_note = {row["note"]: row for row in notice["findings"]}
    assert by_note["Scan::Port_Scan"]["role"] == "actor"
    assert by_note["SSL::Invalid_Server_Cert"]["role"] == "victim"
    assert by_note["ProtocolDetector::Server_Found"]["role"] == "contextual"
    assert by_note["ProtocolDetector::Server_Found"]["severity"] == "medium"

    features = {
        "artifacts": {
            "ips": ["8.8.8.8", EXAMPLE_IP, "1.1.1.1", "9.9.9.9", "8.8.4.4", "1.0.0.1"],
            "domains": [],
        }
    }
    found = _by_indicator(correlate_indicators(features=features, notice_analysis=notice))

    def notes(ip: str) -> set[str]:
        return {signal.value for signal in found.get(ip, _empty()).signals if signal.name == "zeek_notice"}

    assert notes("8.8.8.8") == {"Scan::Port_Scan"}
    assert notes(EXAMPLE_IP) == set()
    assert notes("1.1.1.1") == set()
    assert notes("9.9.9.9") == {"SSL::Invalid_Server_Cert"}
    assert notes("8.8.4.4") == set()
    assert notes("1.0.0.1") == set()


def _empty():
    from app.analysis.correlation import CorrelationResult

    return CorrelationResult(indicator="", indicator_type="ip")


def _monitoring_http():
    epoch = 1_700_000_000.0
    rows = [
        {
            "ts": epoch + index * 60,
            "uid": f"M{index}",
            "id.orig_h": "10.17.0.5",
            "id.resp_h": EXAMPLE_IP,
            "method": "POST",
            "host": EXAMPLE_IP,
            "uri": "/health",
            "user_agent": "curl/8.5.0",
            "username": "",
            "status_code": 200,
        }
        for index in range(20)
    ]
    return analyze_http(pd.DataFrame(rows))


def test_http_only_monitoring_stays_medium_until_an_independent_signal():
    """Twenty scheduled POSTs used to score 0.619 high. Grouped, the stream is one signal."""
    http = _monitoring_http()
    found = _by_indicator(correlate_indicators(features={"artifacts": {"ips": [], "domains": []}}, http_analysis=http))
    ip = found[EXAMPLE_IP]
    assert {signal.name for signal in ip.signals} == {
        "http_ip_host",
        "http_suspicious_ua",
        "http_periodic_post",
        "http_basic_auth",
    }
    assert ip.verdict == "medium"
    # The strongest HTTP weight alone is 0.35. An ungrouped product is ~0.619
    # and a cap-only fix lands on 0.549, so this has to stay on the single signal.
    assert ip.composite_score == pytest.approx(0.35, abs=1e-9)

    beacon = pd.DataFrame([{"src": "10.17.0.5", "dst": EXAMPLE_IP, "score": 0.9}])
    corroborated = _by_indicator(
        correlate_indicators(
            features={"artifacts": {"ips": [EXAMPLE_IP], "domains": []}},
            http_analysis=http,
            beacon_df=beacon,
        )
    )[EXAMPLE_IP]
    assert corroborated.verdict == "high"
    assert corroborated.composite_score > 0.55


def test_explicit_kwargs_override_features_and_old_inputs_stay_unchanged():
    features = {
        "artifacts": {"ips": ["8.8.8.8"], "domains": []},
        "http_analysis": {"ip_literal_hosts": [{"dst": "8.8.8.8", "host": "8.8.8.8"}]},
    }
    osint = {"ips": {"8.8.8.8": {"greynoise": {"classification": "malicious"}}}}
    overridden = correlate_indicators(features=features, osint=osint, http_analysis={})
    assert {signal.name for signal in overridden[0].signals} == {"greynoise_malicious"}

    plain = correlate_indicators(
        features={"artifacts": {"ips": ["8.8.8.8"], "domains": []}},
        osint=osint,
    )
    assert {signal.name for signal in plain[0].signals} == {"greynoise_malicious"}


def test_unknown_scan_notice_with_victim_in_src_remains_context():
    notices = analyze_notices(
        pd.DataFrame.from_records(
            [
                {"ts": 10.0, "note": "Scan::Scan_Victim", "src": EXAMPLE_IP, "msg": "scanned host"},
                {"ts": 11.0, "note": "Local::Malware_Observation", "src": "9.9.9.9", "dst": "8.8.8.8"},
            ]
        )
    )
    assert [row["role"] for row in notices["notices"]] == ["contextual", "contextual"]
    assert notices["notices"][0]["src"] == EXAMPLE_IP
    assert not correlate_indicators(features={"artifacts": {}}, notice_analysis=notices)

    # Saved rows from earlier inference must also remain contextual.
    old_notice = notices["findings"][0] | {"role": "actor", "subject": "src"}
    assert not correlate_indicators(features={"artifacts": {}}, notice_analysis={"findings": [old_notice]})
