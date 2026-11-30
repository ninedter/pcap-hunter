"""Evidence-cited report contracts and provider behavior."""

from __future__ import annotations

import json

from app.agents.evidence import EvidenceService
from app.database.models import Analysis, Case, IOC, IOCType, Severity
from app.database.repository import CaseRepository
from app.llm import providers


def _saved_evidence(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cited.db"))
    case_id = repo.create_case(Case(title="cited report"))
    analysis = Analysis(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="a" * 64,
        packet_count=12,
        features={"flows": [], "artifacts": {"ips": ["198.51.100.7"]}},
        iocs=[IOC(ioc_type=IOCType.IP, value="198.51.100.7", severity=Severity.HIGH, context="Observed beacon")],
    )
    analysis.id = repo.save_analysis(analysis)
    service = EvidenceService(repo)
    page = service.query(analysis, "llm-test", limit=20)
    return repo, analysis, page["items"], page["snapshot_id"]


def test_valid_claim_resolves_saved_evidence_and_persists(tmp_path, monkeypatch):
    from app.services.analysis import update_analysis_report

    repo, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    record = records[0]
    response = {
        "summary": "The capture includes a high priority indicator.",
        "claims": [
            {
                "statement": "The IP was observed in the capture.",
                "severity": "high",
                "confidence": "high",
                "evidence_ids": [record["id"]],
                "techniques": [],
            }
        ],
    }
    monkeypatch.setattr(providers, "_request_cited_json", lambda **kwargs: json.dumps(response))

    report = providers.synthesize_cited_report(
        "lmstudio",
        base_url="http://localhost:1234",
        api_key="local",
        model="test",
        context={"packet_count": 12, "features": analysis.features},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )
    update_analysis_report(analysis, narrative=report.summary, stages=["llm"], warnings=[], cited_report=report, repo=repo)
    saved = repo.get_analysis(analysis.id)

    assert report.outcome == "resolved"
    assert report.claims[0].evidence[0].id == record["id"]
    assert report.claims[0].evidence[0].investigate_url == record["investigate_url"]
    assert saved.session_artifacts["llm_report"]["claims"][0]["evidence_ids"] == [record["id"]]
    assert saved.session_artifacts["llm_report"]["snapshot_id"] == snapshot_id


def test_unknown_ids_drop_claim_and_return_insufficient_evidence(tmp_path, monkeypatch):
    _, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    response = {
        "summary": "Unsupported conclusion",
        "claims": [
            {
                "statement": "Unsupported claim",
                "severity": "critical",
                "confidence": "high",
                "evidence_ids": ["fabricated-id"],
                "techniques": [],
            }
        ],
    }
    monkeypatch.setattr(providers, "_request_cited_json", lambda **kwargs: json.dumps(response))

    report = providers.synthesize_cited_report(
        "openai",
        base_url="",
        api_key="test",
        model="test",
        context={"packet_count": 12, "features": analysis.features},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )

    assert report.outcome == "insufficient_evidence"
    assert report.claims == []
    assert report.dropped_claims == 1
    assert "Unsupported" not in report.summary


def test_invalid_json_retries_once_then_uses_deterministic_summary(tmp_path, monkeypatch):
    _, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    calls = []

    def invalid(**kwargs):
        calls.append(kwargs)
        return "not JSON"

    monkeypatch.setattr(providers, "_request_cited_json", invalid)
    report = providers.synthesize_cited_report(
        "anthropic",
        base_url="",
        api_key="test",
        model="test",
        context={"packet_count": 12, "features": analysis.features},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )

    assert len(calls) == 2
    assert report.outcome == "fallback"
    assert "12 packets" in report.summary
    assert report.claims == []
