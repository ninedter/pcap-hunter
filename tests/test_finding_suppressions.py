"""Suppressions apply on reads and on future analyses with an audit trail."""

from __future__ import annotations

import logging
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


def _beacon_case(repo, client="10.0.0.5", server="93.184.216.34"):
    from app.detectors.registry import DetectionContext, run_detectors

    features = {"artifacts": {"ips": [client, server]}}
    beacon = {"src": client, "dst": server, "dport": 443, "score": 0.8, "first_ts": 1.0, "last_ts": 2.0}
    case_id = repo.create_case(Case(title="Beacon"))
    analysis = Analysis(case_id=case_id, features=features)
    analysis.findings, analysis.detector_versions = run_detectors(DetectionContext(features=features, beacons=[beacon]))
    analysis.iocs = repo.extract_iocs(analysis)
    repo.save_analysis(analysis)
    return analysis


def _mark_beacon(repo, analysis, scope, target, expiry):
    return repo.mark_finding_benign(
        analysis_id=analysis.id,
        finding_id=next(f.id for f in analysis.findings if f.detector == "beacon"),
        scope=scope,
        entity_type="ips",
        entity_value=target,
        reason="Known service",
        actor="analyst",
        expires_at=expiry,
    )


@pytest.fixture
def rule_clock(monkeypatch):
    from app.database import finding_store

    class Clock(datetime):
        current = datetime.now(UTC)

        @classmethod
        def now(cls, tz=None):
            return cls.current.astimezone(tz)

    monkeypatch.setattr(finding_store, "datetime", Clock)
    return Clock


@pytest.mark.parametrize(
    "scope,target,expected",
    [
        ("entity", "10.0.0.5", ("low", "high")),
        ("entity", "93.184.216.34", ("medium", "low")),
        ("detector_entity", "93.184.216.34", ("medium", "low")),
        ("finding", None, ("low", "low")),
    ],
)
def test_beacon_feed_respects_endpoint_scope_and_expiry(tmp_path, rule_clock, scope, target, expected):
    from app.api.feed import IOCFilter, query_iocs

    client, server = "10.0.0.5", "93.184.216.34"
    repo = CaseRepository(str(tmp_path / "scoped.db"))
    first = _beacon_case(repo, client, server)

    def check(case_id, client_level, server_level):
        rows = query_iocs(repo, IOCFilter(case_id=case_id))
        assert {r["value"]: r["severity"] for r in rows} == {client: client_level, server: server_level}
        high = query_iocs(repo, IOCFilter(case_id=case_id, min_score=75))
        assert [r["value"] for r in high] == ([server] if server_level == "high" else [])

    check(first.case_id, "medium", "high")
    expiry = rule_clock.current + timedelta(minutes=1)
    _mark_beacon(repo, first, scope, target, expiry)
    check(first.case_id, *expected)
    future = _beacon_case(repo, client, server)
    check(future.case_id, *(("medium", "high") if scope == "finding" else expected))
    rule_clock.current = expiry
    check(first.case_id, "medium", "high")
    check(future.case_id, "medium", "high")


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.10.4", "198.51.100.7", "fd00::1", "::1"])
def test_non_global_ip_is_capped_at_medium(tmp_path, address):
    repo = CaseRepository(str(tmp_path / "cap.db"))
    saved = repo.get_analysis(_beacon_case(repo, client=address).id)
    assert next(i.severity.value for i in saved.iocs if i.value == address) == "medium"


@pytest.mark.parametrize("bad_blob", [b"\x00not json", b'[{"schema_version":99}]', b'[{"id":"incomplete"}]'])
def test_due_expiry_skips_and_logs_one_unreadable_analysis(tmp_path, rule_clock, caplog, bad_blob):
    from app.api.feed import IOCFilter, query_iocs

    db = str(tmp_path / "corrupt.db")
    repo = CaseRepository(db)
    healthy = _beacon_case(repo)
    damaged = _beacon_case(repo)
    expiry = rule_clock.current + timedelta(seconds=2)
    _mark_beacon(repo, healthy, "entity", "93.184.216.34", expiry)
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE analyses SET findings_json=? WHERE id=?", (bad_blob, damaged.id))
    rule_clock.current = expiry
    assert len(repo.list_cases()) == 2
    assert any(damaged.id in r.getMessage() and r.levelname in {"WARNING", "ERROR"} for r in caplog.records)
    assert repo.get_case(healthy.case_id).id == healthy.case_id
    restarted = CaseRepository(db)
    assert len(restarted.list_cases()) == 2
    assert [r["value"] for r in query_iocs(restarted, IOCFilter(case_id=healthy.case_id, min_score=75))] == [
        "93.184.216.34"
    ]
    with closing(restarted._get_conn()) as conn:
        assert not conn.execute("SELECT 1 FROM agent_state WHERE name GLOB 'ioc_expiry:*'").fetchall()


def test_entity_refresh_decodes_only_analyses_with_matching_iocs(tmp_path, rule_clock, monkeypatch):
    from app.database import finding_store

    repo = CaseRepository(str(tmp_path / "candidates.db"))
    target = "93.184.216.34"
    first = _beacon_case(repo, server=target)
    _beacon_case(repo, client="10.0.0.6", server=target)
    unrelated = _beacon_case(repo, server="8.8.4.4")
    with closing(repo._get_conn()) as conn:
        other_blob = conn.execute("SELECT findings_json FROM analyses WHERE id=?", (unrelated.id,)).fetchone()[0]

    decode = finding_store.decode_blob
    decoded = []

    def track(kind, blob):
        decoded.append(blob)
        return decode(kind, blob)

    monkeypatch.setattr(finding_store, "decode_blob", track)
    expiry = rule_clock.current + timedelta(minutes=1)
    _mark_beacon(repo, first, "entity", target, expiry)
    assert len(decoded) == 2 and other_blob not in decoded
    decoded.clear()
    rule_clock.current = expiry
    repo.list_cases()
    assert len(decoded) == 2 and other_blob not in decoded


@pytest.mark.parametrize(
    "group,observed,entity",
    [
        ("domains", "SeRvIcE.Test.", "service.test"),
        ("hosts", "SeRvIcE.Test.", "service.test"),
        ("ips", "2606:4700:0000:0:0000:0:0000:1111", "2606:4700::1111"),
    ],
)
def test_indexed_entity_refresh_preserves_original_ioc_spellings(tmp_path, group, observed, entity):
    from dataclasses import replace

    from app.database.models import IOC, IOCType

    repo = CaseRepository(str(tmp_path / "spellings.db"))
    case_id = repo.create_case(Case(title="Original indicator spelling"))
    capture = _analysis(repo, case_id, entity)
    finding = replace(capture.findings[0], entities={group: [entity]})
    capture.findings = [finding]
    capture.iocs = [IOC(ioc_type=IOCType.IP if group == "ips" else IOCType.DOMAIN, value=observed)]
    repo.save_analysis(capture)
    assert repo.get_analysis(capture.id).iocs[0].severity.value == "high"
    repo.mark_finding_benign(
        analysis_id=capture.id,
        finding_id=finding.id,
        scope="entity",
        entity_type=group,
        entity_value=entity,
        reason="Expected",
        actor="analyst",
    )
    saved = repo.get_analysis(capture.id)
    assert [(i.value, i.severity.value) for i in saved.iocs] == [(observed, "low")]

    future = Analysis(
        case_id=case_id,
        findings=[replace(finding, entities={group: [observed]})],
        iocs=[IOC(ioc_type=capture.iocs[0].ioc_type, value=entity)],
    )
    repo.save_analysis(future)
    assert repo.get_analysis(future.id).iocs[0].severity.value == "low"


def test_disposition_rechecks_candidates_after_concurrent_write(tmp_path, rule_clock, monkeypatch):
    from app.database import finding_store

    db = str(tmp_path / "snapshot.db")
    repo = CaseRepository(db)
    first = _beacon_case(repo)
    second = _beacon_case(repo)
    target = "93.184.216.34"
    expiry = rule_clock.current + timedelta(minutes=1)
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("DELETE FROM iocs WHERE analysis_id=? AND value=?", (second.id, target))
    decode = finding_store.decode_blob
    concurrent_write = False

    def finish_other_capture(kind, blob):
        nonlocal concurrent_write
        if not concurrent_write:
            with closing(sqlite3.connect(db, timeout=0)) as conn, conn:
                conn.execute(
                    "INSERT INTO iocs(analysis_id,ioc_type,value,severity) VALUES (?,'ip',?,?)",
                    (second.id, target, "high"),
                )
            concurrent_write = True
        return decode(kind, blob)

    monkeypatch.setattr(finding_store, "decode_blob", finish_other_capture)
    _mark_beacon(repo, first, "entity", target, expiry)
    assert concurrent_write
    with closing(repo._get_conn()) as conn:
        assert (
            conn.execute("SELECT severity FROM iocs WHERE analysis_id=? AND value=?", (second.id, target)).fetchone()[0]
            == "low"
        )
        assert conn.execute("SELECT count(*) FROM finding_suppression_audit").fetchone()[0] == 1


@pytest.mark.parametrize("when", ["before_save", "during_snapshot"])
def test_saved_evidence_and_ioc_rows_use_same_entity_disposition(tmp_path, monkeypatch, when):
    import json

    from app.database.evidence_store import EvidenceStore

    repo = CaseRepository(str(tmp_path / "consistent.db"))
    target = "93.184.216.34"
    first = _beacon_case(repo)
    if when == "before_save":
        _mark_beacon(repo, first, "entity", target, None)
    else:
        prepare = EvidenceStore.prepare
        marked = False

        def finish_disposition(self, analysis, **kwargs):
            nonlocal marked
            snapshot = prepare(self, analysis, **kwargs)
            if not marked:
                _mark_beacon(repo, first, "entity", target, None)
                marked = True
            return snapshot

        monkeypatch.setattr(EvidenceStore, "prepare", finish_disposition)

    later = _beacon_case(repo)
    repo.save_analysis(later)
    with closing(repo._get_conn()) as conn:
        assert (
            conn.execute("SELECT count(*) FROM evidence_snapshots WHERE analysis_id=?", (later.id,)).fetchone()[0] == 1
        )
        evidence = [
            json.loads(r[0])
            for r in conn.execute("SELECT record FROM evidence_records WHERE analysis_id=? AND type='ip'", (later.id,))
        ]
    expected = {"10.0.0.5": "medium", target: "low"}
    assert {i.value: i.severity.value for i in repo.get_analysis(later.id).iocs} == expected
    assert {row["value"]: row["severity"] for row in evidence} == expected


@pytest.mark.parametrize("during", ["mark", "expiry"])
def test_refresh_locking_during_concurrent_heartbeat(tmp_path, rule_clock, monkeypatch, during):
    from app.database import repository

    db = str(tmp_path / "busy.db")
    repo = CaseRepository(db)
    target = "93.184.216.34"
    analysis = _beacon_case(repo)
    expiry = rule_clock.current + timedelta(hours=1)
    if during == "expiry":
        _mark_beacon(repo, analysis, "entity", target, expiry)
        rule_clock.current = expiry

    connect = repository.connect_sqlite

    def short_timeout(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.execute("PRAGMA busy_timeout=100")
        return conn

    monkeypatch.setattr(repository, "connect_sqlite", short_timeout)
    plan = repo._plan_rule_ioc_updates
    writes = []

    def plan_with_heartbeat(*args, **kwargs):
        updates = plan(*args, **kwargs)
        # Deterministically interleave a second connection's heartbeat after each read snapshot.
        with closing(sqlite3.connect(db, timeout=0)) as writer, writer:
            try:
                writer.execute(
                    "INSERT OR REPLACE INTO agent_state(name,value) VALUES ('job_heartbeat',?)", (str(len(writes)),)
                )
            except sqlite3.OperationalError as exc:
                assert exc.sqlite_errorcode == sqlite3.SQLITE_BUSY
                writes.append(False)
            else:
                writes.append(True)
        return updates

    monkeypatch.setattr(repo, "_plan_rule_ioc_updates", plan_with_heartbeat)
    if during == "mark":
        _mark_beacon(repo, analysis, "entity", target, expiry)
        assert 2 <= len(writes) <= 3 and writes[0] and not writes[-1]
    else:
        assert repo.list_cases()
        assert repo.list_cases()
        assert writes == [False]
    with closing(repo._get_conn()) as conn:
        assert conn.execute("SELECT severity FROM iocs WHERE value=?", (target,)).fetchone()[0] == (
            "low" if during == "mark" else "high"
        )
        assert conn.execute("SELECT count(*) FROM finding_suppression_audit").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM agent_state WHERE name GLOB 'ioc_expiry:*'").fetchone()[0] == (
            1 if during == "mark" else 0
        )


def test_failed_expiry_refresh_serves_read_and_retries_pending_marker(tmp_path, rule_clock, monkeypatch, caplog):
    from app.database import repository

    db = str(tmp_path / "deferred.db")
    repo = CaseRepository(db)
    analysis = _beacon_case(repo)
    expiry = rule_clock.current + timedelta(minutes=1)
    target = "93.184.216.34"
    _mark_beacon(repo, analysis, "entity", target, expiry)
    rule_clock.current = expiry
    connect = repository.connect_sqlite

    def short_timeout(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.execute("PRAGMA busy_timeout=100")
        return conn

    monkeypatch.setattr(repository, "connect_sqlite", short_timeout)
    caplog.set_level(logging.DEBUG, logger="app.database.repository")
    with closing(sqlite3.connect(db)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        assert repo.get_case(analysis.case_id).id == analysis.case_id
        with closing(repo._get_conn()) as reader:
            assert not reader.in_transaction
            assert reader.execute("PRAGMA busy_timeout").fetchone()[0] == 100
            assert reader.execute("SELECT 1 FROM agent_state WHERE name GLOB 'ioc_expiry:*'").fetchone()
            assert reader.execute("SELECT severity FROM iocs WHERE value=?", (target,)).fetchone()[0] == "low"
    # Losing the claim to another writer is the normal path: one quiet line, no warning or traceback.
    expiry_logs = [r for r in caplog.records if "expir" in r.getMessage().lower()]
    assert expiry_logs and all(r.levelno == logging.DEBUG and not r.exc_info for r in expiry_logs)
    with closing(repo._get_conn()) as reader:
        assert reader.execute("SELECT 1 FROM agent_state WHERE name GLOB 'ioc_expiry:*'").fetchone() is None
        assert reader.execute("SELECT severity FROM iocs WHERE value=?", (target,)).fetchone()[0] == "high"


def test_concurrent_expiry_readers_plan_once_and_serve_committed_grades(tmp_path, rule_clock, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from app.api.feed import IOCFilter, query_iocs

    db = str(tmp_path / "readers.db")
    repo = CaseRepository(db)
    analysis = _beacon_case(repo)
    peer = "93.184.216.34"
    expiry = rule_clock.current + timedelta(minutes=1)
    marked = _mark_beacon(repo, analysis, "entity", peer, expiry)
    rule_clock.current = expiry

    plan = CaseRepository._plan_rule_ioc_updates
    started, release = Event(), Event()
    planned = []

    def pause_first_plan(self, conn, rule):
        planned.append(rule["id"])
        if not started.is_set():
            started.set()
            assert release.wait(timeout=10)
        return plan(self, conn, rule)

    monkeypatch.setattr(CaseRepository, "_plan_rule_ioc_updates", pause_first_plan)

    def read_grade():
        rows = query_iocs(CaseRepository(db), IOCFilter(case_id=analysis.case_id))
        return next(row["severity"] for row in rows if row["value"] == peer)

    with ThreadPoolExecutor(max_workers=4) as pool:
        first = pool.submit(read_grade)
        try:
            assert started.wait(timeout=5)
            others = [pool.submit(read_grade) for _ in range(3)]
            grades = [reader.result(timeout=5) for reader in others]
            assert planned == [marked["id"]]
            assert grades == ["low"] * 3
        finally:
            release.set()
        assert first.result(timeout=5) == "high"

    assert read_grade() == "high"
    assert planned == [marked["id"]]
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("SELECT 1 FROM agent_state WHERE name GLOB 'ioc_expiry:*'").fetchone() is None


def test_unexpected_expiry_refresh_error_still_warns_and_serves_the_read(tmp_path, monkeypatch, caplog):
    from app.database import repository

    repo = CaseRepository(str(tmp_path / "broken.db"))

    def broken(self, conn):
        raise sqlite3.DatabaseError("disk I/O error")

    monkeypatch.setattr(repository.CaseRepository, "_refresh_expired_iocs", broken)
    with closing(repo._get_conn()) as reader:
        assert tuple(reader.execute("SELECT 1").fetchone()) == (1,)
    warnings = [r for r in caplog.records if "expir" in r.getMessage().lower() and r.levelno >= logging.WARNING]
    assert warnings and warnings[0].exc_info
