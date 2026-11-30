"""Ratchet detector accuracy over committed, independently labelled cases."""

from __future__ import annotations

import json

import pytest

from app import config as C
from app.pipeline.zeek import extract_ja3_from_zeek_tables
from scripts.make_corpus import DEFAULT_SEED, FLOW_SAMPLE_CAP, generate
from tests.corpus.harness import (
    CORPUS_ROOT,
    DETECTORS,
    CaseResult,
    baseline_payload,
    case_dirs,
    evaluate_case,
    evaluate_corpus,
    fixture_digest,
    metrics,
)


def test_metric_accounting_counts_findings_and_benign_false_positives():
    """One repeated identity counts once, and benign mistakes remain visible."""
    blank = {detector: frozenset() for detector in DETECTORS}
    benign = CaseResult(
        "benign/example",
        "benign",
        blank,
        {**blank, "dga": frozenset({("cdn.test",)})},
        0,
        0,
    )
    malicious = CaseResult(
        "malicious/example",
        "malicious",
        {**blank, "dga": frozenset({("one.test",), ("two.test",)})},
        {**blank, "dga": frozenset({("one.test",), ("other.test",)})},
        0,
        0,
    )
    assert metrics([benign, malicious])["dga"] == {
        "tp": 1,
        "fp": 2,
        "fn": 1,
        "precision": 0.333333,
        "recall": 0.5,
        "benign_fp": 1,
    }


def test_corpus_is_reproducible_and_small(tmp_path):
    """Committed fixtures must match the generator and remain cheap to distribute."""
    assert FLOW_SAMPLE_CAP == C.MAX_FLOW_SAMPLES
    generated = generate(tmp_path, seed=DEFAULT_SEED)
    committed = [CORPUS_ROOT / "detection-profile.yaml"]
    committed.extend(path for case in case_dirs() for path in case.parent.iterdir())
    assert {path.relative_to(tmp_path) for path in generated} == {path.relative_to(CORPUS_ROOT) for path in committed}
    assert fixture_digest(tmp_path) == fixture_digest()
    assert sum(path.stat().st_size for path in generated) < 5_000_000


def test_corpus_covers_required_scenarios_and_late_evidence():
    """The last critical observations must sit beyond early 100/250 row views."""
    cases = {path.parent.name for path in case_dirs()}
    assert {
        "polling_heartbeat",
        "backup_upload",
        "windows_update_tls",
        "windows_ja3_c2",
        "noisy_cdn_dns",
        "ipv6_traffic",
        "jittered_c2_beacon",
        "low_and_slow_beacon",
        "dga_burst",
        "dns_tunnel",
        "fast_flux",
        "bad_cert_c2",
        "high_volume_exfil",
        "late_critical_ioc",
        "notice_capture_loss",
        "zeek_port_scan",
        "downloaded_file",
        "malware_upload",
        "web_browsing",
        "http_cleartext_c2",
        "heldout_hourly_beacon",
        "heldout_stable_dns_pool",
        "heldout_growing_flux",
        "heldout_named_upload",
        "heldout_raw_upload",
        "heldout_fixed_pool",
        "heldout_named_theft",
        "heldout_48mb_named_theft",
        "heldout_shared_destination_upload",
        "heldout_reused_small_flux_pool",
        "heldout_reused_large_flux_pool",
        "heldout_http_virtual_hosts",
        "heldout_monitoring_http",
    } <= cases
    late = CORPUS_ROOT / "malicious" / "late_critical_ioc"
    dns_rows = [json.loads(line) for line in (late / "dns.log").read_text(encoding="utf-8").splitlines()]
    ssl_rows = [json.loads(line) for line in (late / "ssl.log").read_text(encoding="utf-8").splitlines()]
    flows = json.loads((late / "flow_features.json").read_text(encoding="utf-8"))["flows"]
    assert len(dns_rows) > 300 and dns_rows[300]["query"] == "xkqjzvbnmwpl.test"
    assert len(ssl_rows) > 300 and ssl_rows[300]["ja3"] == "6734f37431670b3ab4292b8f60f29984"
    assert len(flows) > 260 and flows[260]["dport"] == "4444"


def test_shared_windows_ja3_with_ordinary_ja3s_is_benign():
    """The production Zeek extraction path must retain JA3S without flagging a shared JA3."""
    case = CORPUS_ROOT / "benign" / "windows_update_tls"
    rows, summary = extract_ja3_from_zeek_tables({"ssl.log": str(case / "ssl.log")})
    assert rows["ja3"].tolist() == ["72a589da586844d7f0818ce684948eea"]
    assert rows["ja3s"].tolist() == ["3f4e5d6c7b8a9012a3b4c5d6e7f8091a"]
    assert rows["ja3_malware"].tolist() == [False]
    assert summary["malware_detected"] is False
    result = evaluate_case(case / "labels.yaml")
    assert result.kind == "benign"
    assert not result.ja3_corroboration
    assert result.expected["ja3_malware"] == result.observed["ja3_malware"] == frozenset()


def test_monitoring_http_case_stays_below_a_high_verdict():
    """The labelled HTTP findings are real. One scripted stream must not become a high verdict."""
    from app.analysis.correlation import correlate_indicators
    from app.pipeline.http_analysis import analyze_http
    from app.pipeline.zeek import load_zeek_any

    case = CORPUS_ROOT / "benign" / "heldout_monitoring_http"
    http = analyze_http(load_zeek_any(str(case / "http.log")))
    found = {
        item.indicator: item
        for item in correlate_indicators(features={"artifacts": {"ips": [], "domains": []}}, http_analysis=http)
    }
    ip = found["151.101.1.70"]
    assert {signal.name for signal in ip.signals} >= {
        "http_ip_host",
        "http_suspicious_ua",
        "http_periodic_post",
        "http_basic_auth",
    }
    assert ip.verdict == "medium"
    assert ip.composite_score == pytest.approx(0.35, abs=1e-9)


def test_corpus_detector_names_match_generator():
    """The harness and the generator must name the same detectors in the same order."""
    from scripts.make_corpus import DETECTORS as generated

    assert generated == DETECTORS


def test_detector_precision_recall_and_benign_fp_do_not_regress():
    """Keep the current measured floor without pretending it is a quality target."""
    baseline = json.loads((CORPUS_ROOT / "baseline.json").read_text(encoding="utf-8"))
    cases = evaluate_corpus()
    current = baseline_payload(cases)
    assert baseline["schema"] == 1
    assert baseline["fixture_sha256"] == current["fixture_sha256"]
    assert baseline["cases"] == current["cases"]
    measured = metrics(cases)
    for detector in DETECTORS:
        old = baseline["metrics"][detector]
        now = measured[detector]
        assert now["tp"] >= old["tp"], detector
        assert now["fp"] <= old["fp"], detector
        assert now["fn"] <= old["fn"], detector
        assert now["precision"] >= old["precision"], detector
        assert now["recall"] >= old["recall"], detector
        assert now["benign_fp"] <= old["benign_fp"], detector

    # Aggregate counts can hide a traded detection. Retain every already found
    # labelled identity in its original case.
    for case in cases:
        for detector in DETECTORS:
            previous = {tuple(identity) for identity in baseline["observed_true_positives"][case.case_id][detector]}
            assert previous <= case.expected[detector] & case.observed[detector]
            old = baseline["case_counts"][case.case_id][detector]
            tp, fp, fn = case.confusion(detector)
            assert tp >= old["tp"] and fp <= old["fp"] and fn <= old["fn"]


def test_shared_windows_ja3_with_c2_ja3s_maps_to_web_protocols():
    case = CORPUS_ROOT / "malicious" / "windows_ja3_c2"
    result = evaluate_case(case / "labels.yaml")
    assert result.expected["ja3_malware"] == result.observed["ja3_malware"] == frozenset()
    assert result.ja3_corroboration == frozenset({("T1071.001", "Cobalt Strike")})
