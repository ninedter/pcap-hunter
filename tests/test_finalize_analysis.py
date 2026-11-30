"""The shared finalizer saves equivalent derived evidence for every caller."""

from __future__ import annotations

from app.database.models import Case
from app.database.repository import CaseRepository


def test_finalization_persists_findings_even_without_an_llm(tmp_path):
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.services.analysis import finalize_analysis

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="offline"))
    beacon = {
        "src": "10.0.0.1",
        "dst": "8.8.8.8",
        "dport": 443,
        "score": 0.92,
        "cv": 0.1,
        "pkts": 100,
        "first_ts": 1_700_000_000,
    }
    flow = {
        "src": "10.0.0.1",
        "dst": "8.8.8.8",
        "sport": "54321",
        "dport": "443",
        "proto": "tcp",
        "count": 100,
        "bytes": 2_000_000,
        "first_ts": 1_700_000_000,
        "last_ts": 1_700_000_120,
    }
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="a" * 64,
        packet_count=100,
        features={"flows": [flow], "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"], "domains": []}},
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[beacon],
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["pyshark_pass", "beacon"],
        warnings=[],
        duration_seconds=1.5,
        report="",
        provenance={"egress": {"policy": "offline"}},
        rdns_map={},
    )

    analysis = finalize_analysis(source, repo=repo)
    saved = repo.get_analysis(analysis.id)

    assert saved.report == ""
    assert saved.features["beacon_records"] == [beacon]
    assert saved.session_artifacts["beacon_records"] == [beacon]
    assert saved.session_artifacts["ja3_coverage"] == "not_run"
    assert saved.capture_metrics["detectors"]["correlation"] == "available"
    assert saved.capture_metrics["egress"] == {"policy": "offline"}
    assert saved.correlations and any(
        signal["name"] == "beacon_score" for result in saved.correlations for signal in result["signals"]
    )
    assert saved.attack_timeline and any(event["event_type"] == "c2_beacon" for event in saved.attack_timeline)
    assert saved.attack_mapping is not None
    assert saved.iocs


def test_report_update_preserves_saved_findings_and_snapshot(tmp_path):
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.services.analysis import finalize_analysis, update_analysis_report

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="report"))
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="b" * 64,
        packet_count=0,
        features={"flows": [], "artifacts": {"ips": [], "domains": []}},
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[],
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["pcap_count"],
        warnings=[],
        duration_seconds=1.0,
        report="original",
        provenance=None,
        rdns_map={},
    )
    analysis = finalize_analysis(source, repo=repo)
    original = repo.get_analysis(analysis.id)
    with repo._get_conn() as conn:
        before_snapshots = [
            row[0]
            for row in conn.execute("SELECT snapshot_id FROM evidence_snapshots WHERE analysis_id=?", (analysis.id,))
        ]
    updated = update_analysis_report(
        original, narrative="rewritten", stages=["pcap_count", "llm"], warnings=[], repo=repo
    )
    reopened = repo.get_analysis(analysis.id)

    assert updated.id == original.id == reopened.id
    assert reopened.report == "rewritten"
    assert reopened.report_updated_at is not None
    assert reopened.analyzed_at == original.analyzed_at
    assert reopened.features == original.features
    assert reopened.correlations == original.correlations
    assert reopened.attack_timeline == original.attack_timeline
    assert reopened.session_artifacts["ja3_coverage"] == "not_run"
    with repo._get_conn() as conn:
        after_snapshots = [
            row[0]
            for row in conn.execute("SELECT snapshot_id FROM evidence_snapshots WHERE analysis_id=?", (analysis.id,))
        ]
    assert after_snapshots == before_snapshots
