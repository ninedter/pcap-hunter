"""Evidence storage remains atomic and immutable under the database facade."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime

import pytest

from app.agents.registry import AgentRegistry
from app.analysis.correlation import CorrelationResult, CorrelationSignal
from app.analysis.narrator import TimelineEvent
from app.database import evidence_store
from app.database.models import IOC, Analysis, Case, IOCType, Severity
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
        timestamp=datetime(2026, 11, 30, tzinfo=UTC),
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
    with closing(repo._get_conn()) as conn, conn:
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
    with closing(repo._get_conn()) as conn, conn:
        assert (
            conn.execute("SELECT count(*) FROM evidence_snapshots WHERE analysis_id=?", (analysis.id,)).fetchone()[0]
            == 1
        )


def test_cancelled_agent_analysis_cannot_be_inserted(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case1", title="Case"))
    with closing(repo._get_conn()) as conn, conn:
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


def test_snapshot_keeps_id_and_serializes_outside_write_transaction(tmp_path, monkeypatch):
    repo = CaseRepository(str(tmp_path / "evidence.db"))
    repo.create_case(Case(id="case", title="Evidence"))
    analysis = Analysis(
        id="capture",
        case_id="case",
        pcap_hash="ab" * 32,
        analyzed_at=datetime(2026, 4, 27, tzinfo=UTC),
        packet_count=2,
        features={"flows": [{"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 2}]},
        iocs=[IOC(ioc_type=IOCType.DOMAIN, value="example.org", severity=Severity.HIGH)],
    )

    original = evidence_store.canonical
    write_lock_states = []

    def observe(value):
        # A second SQLite connection can acquire a write lock while the
        # snapshot is built only if the first writer has not started yet.
        with closing(repo._get_conn()) as conn, conn:
            conn.execute("PRAGMA busy_timeout=0")
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                assert exc.sqlite_errorcode == sqlite3.SQLITE_BUSY
                write_lock_states.append(True)
            else:
                write_lock_states.append(False)
        return original(value)

    monkeypatch.setattr(evidence_store, "canonical", observe)
    repo.save_analysis(analysis)
    with closing(repo._get_conn()) as conn, conn:
        snapshot_id = conn.execute("SELECT snapshot_id FROM evidence_snapshots").fetchone()[0]
        records = conn.execute("SELECT kind, position FROM evidence_records ORDER BY kind, position").fetchall()
    assert snapshot_id == "fd9fe3144b773759f1f09a52758472bd3d53f11143b8481f5cc9c457b4f45be8"
    assert [tuple(row) for row in records] == [("evidence", 0), ("flows", 0)]
    assert write_lock_states and not any(write_lock_states)
