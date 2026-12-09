"""Suppressions apply on reads and on future analyses with an audit trail."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta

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
    expiry = datetime.now(UTC) + timedelta(hours=1)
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
    expiry = datetime.now(UTC) + timedelta(hours=1)
    entry = repo.mark_finding_benign(**rule, entity_value="noise.test", expires_at=expiry)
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
        with pytest.raises(sqlite3.IntegrityError, match="suppression_is_append_only"):
            conn.execute(
                "UPDATE finding_suppressions SET entity_value='altered.test', expires_at=NULL WHERE id=?",
                (entry["id"],),
            )
        with pytest.raises(sqlite3.IntegrityError, match="suppression_is_append_only"):
            conn.execute("DELETE FROM finding_suppressions WHERE id=?", (entry["id"],))
    (audit,) = repo.list_finding_suppression_audit(entry["id"])
    assert {name: audit[name] for name in rule} == rule
    assert audit["detector"] == "dns_dga"
    assert audit["entity_value"] == "noise.test"
    assert audit["expires_at"] == expiry.isoformat()


def test_v4_audit_upgrade_preserves_original_and_appends_recorded_rule_snapshot(tmp_path):
    from app.database.migrations import _finding_schema

    path = str(tmp_path / "cases.db")
    repo = CaseRepository(db_path=path)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("DROP TABLE finding_suppression_audit")
        conn.execute("DROP TABLE finding_suppressions")
        _finding_schema(conn)
        expiry = "2099-02-01T00:00:00+00:00"
        conn.execute(
            "INSERT INTO finding_suppressions "
            "(id,scope,detector,entity_type,entity_value,reason,actor,created_at,expires_at) "
            "VALUES (1,'detector_entity','dns_dga','domains','noise.test','original','analyst','2026-11-30',?)",
            (expiry,),
        )
        conn.execute(
            "INSERT INTO finding_suppression_audit (suppression_id,action,actor,reason,at) "
            "VALUES (1,'mark_benign','analyst','original','2026-11-30')"
        )
        conn.execute("PRAGMA user_version=4")

    repo = CaseRepository(db_path=path)
    original, snapshot = repo.list_finding_suppression_audit(1)
    assert original["scope"] is None
    assert snapshot["action"] == "legacy_rule_snapshot"
    assert snapshot["scope"] == "detector_entity"
    assert snapshot["entity_value"] == "noise.test"
    assert snapshot["expires_at"] == expiry
    assert len(CaseRepository(db_path=path).list_finding_suppression_audit(1)) == 2


def test_entity_rule_updates_existing_and_future_iocs_without_losing_other_findings(tmp_path):
    from app.api.feed import IOCFilter, query_iocs

    repo = CaseRepository(str(tmp_path / "scopes.db"))
    cid = repo.create_case(Case(title="Shared indicators"))
    domain = "noise.test"

    def capture(detector):
        analysis = _analysis(repo, cid, domain, detector)
        analysis.features = {"artifacts": {"domains": [domain]}}
        analysis.iocs = repo.extract_iocs(analysis)
        repo.save_analysis(analysis)
        return analysis

    first = capture("dns_dga")
    second = capture("dns_dga")
    unrelated = capture("dns_tunnel")
    common = dict(
        analysis_id=first.id,
        finding_id=first.findings[0].id,
        entity_type="domains",
        entity_value=domain,
        actor="analyst",
        reason="Expected service",
    )
    repo.mark_finding_benign(scope="detector_entity", **common)
    third = capture("dns_dga")
    assert [repo.get_analysis(item.id).iocs[0].severity.value for item in (first, second, third, unrelated)] == [
        "low",
        "low",
        "low",
        "high",
    ]
    assert query_iocs(repo, IOCFilter(case_id=cid))[0]["severity"] == "high"
    repo.mark_finding_benign(scope="entity", **common)
    assert query_iocs(repo, IOCFilter(case_id=cid))[0]["severity"] == "low"
