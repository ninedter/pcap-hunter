"""Evidence storage remains atomic and immutable under the database facade."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

import pytest

from app.agents.registry import AgentRegistry
from app.analysis.correlation import CorrelationResult, CorrelationSignal
from app.analysis.narrator import TimelineEvent
from app.database.models import IOC, Analysis, Case, IOCType
from app.database.repository import CaseRepository


def test_production_shaped_findings_round_trip_and_snapshot_is_immutable(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case1", title="Case"))
    correlation = CorrelationResult(
        indicator="198.51.100.7",
        indicator_type="ip",
        signals=[CorrelationSignal("beacon", 0.9, 0.9, "beacon")],
        composite_score=0.9,
        verdict="high",
    )
    timeline = TimelineEvent(
        timestamp=datetime(2026, 11, 30, tzinfo=timezone.utc),
        event_type="beacon",
        description="Regular outbound traffic",
        severity="high",
        dest_ip="198.51.100.7",
    )
    analysis = Analysis(
        id="analysis1",
        case_id="case1",
        pcap_path="sample.pcap",
        pcap_hash="abc123",
        features={"flows": [{"src": "10.0.0.2", "dst": "198.51.100.7", "proto": "tcp", "count": 3}]},
        correlations=[correlation.to_dict()],
        attack_timeline=[timeline.to_dict()],
        iocs=[IOC(ioc_type=IOCType.IP, value="198.51.100.7")],
    )
    repo.save_analysis(analysis)
    saved = repo.get_analysis(analysis.id)
    assert saved.correlations == [correlation.to_dict()]
    assert saved.attack_timeline == [timeline.to_dict()]
    with repo._get_conn() as conn:
        snapshot = conn.execute(
            "SELECT snapshot_id FROM evidence_snapshots WHERE analysis_id=?", (analysis.id,)
        ).fetchone()[0]
        record = conn.execute(
            "SELECT record FROM evidence_records WHERE analysis_id=? LIMIT 1", (analysis.id,)
        ).fetchone()[0]
        assert json.loads(record)["schema_version"] == 1
        with pytest.raises(sqlite3.IntegrityError, match="snapshot_is_immutable"):
            conn.execute("UPDATE evidence_snapshots SET case_id='changed' WHERE snapshot_id=?", (snapshot,))
        conn.rollback()
    repo.save_analysis(analysis)
    with repo._get_conn() as conn:
        assert (
            conn.execute("SELECT count(*) FROM evidence_snapshots WHERE analysis_id=?", (analysis.id,)).fetchone()[0]
            == 1
        )


def test_cancelled_agent_analysis_cannot_be_inserted(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case1", title="Case"))
    with repo._get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id,case_id,pcap_path,status) VALUES ('j_cancel','case1','sample.pcap','cancelled')"
        )
    with pytest.raises(sqlite3.IntegrityError, match="agent_job_cancelled"):
        repo.save_analysis(Analysis(id="j_cancel_analysis", case_id="case1", pcap_path="sample.pcap"))
    assert repo.get_analysis("j_cancel_analysis") is None


def test_agent_retry_response_stays_flat_and_versioned(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    registry = AgentRegistry(repo)
    response = {"case_id": "case1", "job_id": "j_1"}
    with registry.connection(write=True) as conn:
        registry.remember(conn, "actor", "key", "capture", "digest", response)
    with registry.connection() as conn:
        raw = conn.execute("SELECT response FROM agent_retries").fetchone()[0]
        assert json.loads(raw)["case_id"] == "case1"
        assert json.loads(raw)["schema_version"] == 1
        assert registry.retry(conn, "actor", "key", "capture", "digest") == response
