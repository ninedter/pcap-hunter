"""Suppressions apply on reads and on future analyses with an audit trail."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from app.database.models import Analysis, Case
from app.database.repository import CaseRepository


def _analysis(repo: CaseRepository, case_id: str, domain: str, detector: str = "dns_dga") -> Analysis:
    from app.contracts.findings import Finding

    finding = Finding.create(
        detector=detector,
        detector_version="1",
        key={"domain": domain},
        category="dns",
        severity="high",
        confidence=0.8,
        title="Generated domain",
        summary="DGA",
        entities={"domains": [domain]},
    )
    analysis = Analysis(
        case_id=case_id, pcap_path="capture.pcap", features={"flows": [], "artifacts": {}}, findings=[finding]
    )
    repo.save_analysis(analysis)
    return analysis


def test_entity_suppression_applies_to_future_findings_and_expires(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="suppress"))
    first = _analysis(repo, case_id, "noise.test")
    expiry = datetime.now(timezone.utc) + timedelta(hours=1)
    entry = repo.mark_finding_benign(
        analysis_id=first.id,
        finding_id=first.findings[0].id,
        scope="entity",
        entity_type="domains",
        entity_value="noise.test",
        reason="Approved tenant",
        actor="local analyst",
        expires_at=expiry,
    )
    assert repo.get_analysis(first.id).findings[0].suppressed
    future = _analysis(repo, case_id, "noise.test")
    assert repo.get_analysis(future.id).findings[0].suppression_reason == "Approved tenant"
    assert repo.list_finding_suppression_audit(entry["id"])[0]["actor"] == "local analyst"
    assert not repo.get_analysis(first.id, at=expiry + timedelta(seconds=1)).findings[0].suppressed


def test_finding_scope_does_not_hide_other_analysis_and_reason_is_required(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="local disposition"))
    first = _analysis(repo, case_id, "noise.test")
    with pytest.raises(ValueError, match="reason"):
        repo.mark_finding_benign(
            analysis_id=first.id, finding_id=first.findings[0].id, scope="finding", reason="", actor="local analyst"
        )
    repo.mark_finding_benign(
        analysis_id=first.id,
        finding_id=first.findings[0].id,
        scope="finding",
        reason="False alarm",
        actor="local analyst",
    )
    second = _analysis(repo, case_id, "noise.test")
    assert repo.get_analysis(first.id).findings[0].suppressed
    assert not repo.get_analysis(second.id).findings[0].suppressed


def test_detector_entity_scope_requires_both_matches_and_audit_is_immutable(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="detector disposition"))
    first = _analysis(repo, case_id, "noise.test")
    rule = {
        "analysis_id": first.id,
        "finding_id": first.findings[0].id,
        "scope": "detector_entity",
        "entity_type": "domains",
        "reason": "Approved traffic",
        "actor": "local analyst",
    }

    with pytest.raises(ValueError, match="entity must belong to the finding"):
        repo.mark_finding_benign(**rule, entity_value="unrelated.test")
    entry = repo.mark_finding_benign(**rule, entity_value="noise.test")
    same_target = _analysis(repo, case_id, "noise.test")
    different_detector = _analysis(repo, case_id, "noise.test", detector="dns_tunnel")
    different_entity = _analysis(repo, case_id, "other.test")
    assert repo.get_analysis(same_target.id).findings[0].suppressed
    assert not repo.get_analysis(different_detector.id).findings[0].suppressed
    assert not repo.get_analysis(different_entity.id).findings[0].suppressed

    with closing(repo._get_conn()) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="audit_is_append_only"):
            conn.execute("UPDATE finding_suppression_audit SET reason='altered' WHERE suppression_id=?", (entry["id"],))
        with pytest.raises(sqlite3.IntegrityError, match="audit_is_append_only"):
            conn.execute("DELETE FROM finding_suppression_audit WHERE suppression_id=?", (entry["id"],))
    assert repo.list_finding_suppression_audit(entry["id"])[0]["reason"] == rule["reason"]
