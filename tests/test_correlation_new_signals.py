"""Correlation intake for fast-flux, http.log and Zeek notice findings.

The dicts below match the keys ``analyze_dns``, ``analyze_http`` and
``analyze_notices`` actually emit. Signals are CorrelationSignal instances.
"""

from __future__ import annotations

from app.analysis.correlation import CorrelationSignal, correlate_indicators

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
