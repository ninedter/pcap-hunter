# tests/api/test_gc.py
"""Tests for background garbage collection."""

from __future__ import annotations

import asyncio
import os
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from app.api import app as api_app
from app.api import gc
from app.api.feed import IOCFilter, query_iocs
from app.api.gc import gc_sweep
from app.api.settings import APISettings
from app.database.models import IOC, Analysis, Case, IOCType, Job, JobStatus, Severity
from app.database.repository import CaseRepository


def _settings(tmp_path) -> APISettings:
    return APISettings(
        main_key="x",
        feed_key=None,
        host="127.0.0.1",
        port=8000,
        workers=1,
        queue_depth=10,
        max_pcap_bytes=10**9,
        upload_timeout_seconds=60,
        pcap_ttl_days=1,
        artifact_ttl_days=2,
        job_ttl_days=3,
        require_https=False,
        cors_origins=[],
    )


def test_gc_removes_old_pcap_files(tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    old = uploads / "old.pcap"
    old.write_bytes(b"x" * 1000)
    fresh = uploads / "fresh.pcap"
    fresh.write_bytes(b"y" * 1000)

    # Backdate `old.pcap` by 10 days
    ten_days_ago = (datetime.now() - timedelta(days=10)).timestamp()
    os.utime(old, (ten_days_ago, ten_days_ago))

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    settings = _settings(tmp_path)

    stats = gc_sweep(repo=repo, settings=settings, uploads_dir=uploads, artifacts_dir=tmp_path / "artifacts")
    assert stats["pcaps_deleted"] == 1
    assert not old.exists()
    assert fresh.exists()


@pytest.mark.parametrize("status", [JobStatus.QUEUED, JobStatus.RUNNING])
def test_gc_keeps_expired_capture_needed_by_active_job(tmp_path, monkeypatch, status):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    needed = uploads / "needed.pcap"
    needed.write_bytes(b"capture")
    unused = uploads / "unused.pcap"
    unused.write_bytes(b"capture")
    old = (datetime.now() - timedelta(days=10)).timestamp()
    for capture in (needed, unused):
        os.utime(capture, (old, old))

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="queued analysis"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path=str(needed)))
    if status == JobStatus.RUNNING:
        repo.update_job_status(job_id, status)
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_TTL_DAYS", "1")

    stats = gc_sweep(repo, _settings(tmp_path), uploads, tmp_path / "artifacts")

    assert stats["pcaps_deleted"] == 1
    assert needed.exists()
    assert not unused.exists()

    repo.update_job_status(job_id, JobStatus.DONE)
    after_completion = gc_sweep(repo, _settings(tmp_path), uploads, tmp_path / "artifacts")
    assert after_completion["pcaps_deleted"] == 1
    assert not needed.exists()


def test_gc_deletes_old_job_rows(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="t"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    repo.update_job_status(job_id, JobStatus.DONE)

    # Backdate finished_at by 10 days
    conn = repo._get_conn()
    try:
        old = (datetime.now() - timedelta(days=10)).isoformat()
        conn.execute("UPDATE jobs SET finished_at=? WHERE id=?", (old, job_id))
        conn.commit()
    finally:
        conn.close()

    settings = _settings(tmp_path)
    stats = gc_sweep(
        repo=repo, settings=settings, uploads_dir=tmp_path / "uploads", artifacts_dir=tmp_path / "artifacts"
    )
    assert stats["jobs_deleted"] >= 1
    assert repo.get_job(job_id) is None


def test_gc_removes_old_run_dirs_keeps_fresh(tmp_path, monkeypatch):
    """Carve output lives in per-run subdirs (data/carved/<run_id>/) — GC must
    remove expired top-level directories, not only loose files."""
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    old_dir = artifacts / "case1_deadbeef"
    old_dir.mkdir()
    (old_dir / "stream1_aaaa.bin").write_bytes(b"x" * 100)
    fresh_dir = artifacts / "case2_cafef00d"
    fresh_dir.mkdir()
    (fresh_dir / "stream2_bbbb.bin").write_bytes(b"y" * 100)

    # Backdate the old run dir past artifact_ttl_days (2 in _settings)
    ten_days_ago = (datetime.now() - timedelta(days=10)).timestamp()
    os.utime(old_dir, (ten_days_ago, ten_days_ago))

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    settings = _settings(tmp_path)
    monkeypatch.setenv("PCAP_HUNTER_API_ARTIFACT_TTL_DAYS", "2")

    stats = gc_sweep(repo=repo, settings=settings, uploads_dir=tmp_path / "uploads", artifacts_dir=artifacts)
    assert stats["artifacts_deleted"] == 1
    assert not old_dir.exists()
    assert fresh_dir.exists()
    assert (fresh_dir / "stream2_bbbb.bin").exists()


def test_gc_keeps_fresh_files(tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    fresh = uploads / "fresh.pcap"
    fresh.write_bytes(b"y" * 1000)

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    settings = _settings(tmp_path)

    stats = gc_sweep(repo=repo, settings=settings, uploads_dir=uploads, artifacts_dir=tmp_path / "artifacts")
    assert stats["pcaps_deleted"] == 0
    assert fresh.exists()


def test_gc_handles_missing_directory(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    settings = _settings(tmp_path)

    stats = gc_sweep(
        repo=repo,
        settings=settings,
        uploads_dir=tmp_path / "nonexistent",
        artifacts_dir=tmp_path / "also_nonexistent",
    )
    assert stats["pcaps_deleted"] == 0
    assert stats["artifacts_deleted"] == 0


# ---------------------------------------------------------------------------
# Task 5b: orphan reconcile sweep
# ---------------------------------------------------------------------------


def _seed_case_with_children(repo: CaseRepository, case_id: str) -> tuple[str, str]:
    """Seed a case with an analysis, IOC, note, tag link, and job (production shapes)."""
    repo.create_case(Case(id=case_id, title="t", tags=["soar:tines"]))
    analysis_id = repo.save_analysis(
        Analysis(
            case_id=case_id,
            pcap_path="/tmp/x.pcap",
            pcap_hash="hash",
            iocs=[IOC(ioc_type=IOCType.IP, value="203.0.113.7", severity=Severity.HIGH)],
        )
    )
    repo.add_note(case_id, "investigating", analysis_id=analysis_id)
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    return analysis_id, job_id


def test_gc_reconciles_orphaned_case_children(tmp_path):
    """Pre-cascade delete_case removed only the cases row; GC must heal the leftovers."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    analysis_id, job_id = _seed_case_with_children(repo, "feed0001")

    # Simulate legacy damage: only the cases row goes away (the FK pragma is
    # off per connection, so children survive exactly as the old single-table
    # delete_case left them).
    conn = repo._get_conn()
    try:
        conn.execute("DELETE FROM cases WHERE id=?", ("feed0001",))
        conn.commit()
    finally:
        conn.close()
    assert [r["value"] for r in query_iocs(repo, IOCFilter())] == ["203.0.113.7"], "orphan poisons the feed"

    stats = gc_sweep(
        repo=repo, settings=_settings(tmp_path), uploads_dir=tmp_path / "uploads", artifacts_dir=tmp_path / "artifacts"
    )

    # analysis + ioc + analysis-note + case_tag + job
    assert stats["orphaned_rows_deleted"] == 5
    assert repo.get_analysis(analysis_id) is None
    assert repo.get_job(job_id) is None
    assert query_iocs(repo, IOCFilter()) == [], "the feed must stop serving orphaned IOCs"
    conn = repo._get_conn()
    try:
        for table in ("analyses", "iocs", "notes", "case_tags", "jobs"):
            count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            assert count == 0, f"orphaned {table} rows must be reconciled"
    finally:
        conn.close()


def test_gc_orphan_sweep_keeps_healthy_cases(tmp_path):
    """A live case with children must come through the sweep untouched."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    analysis_id, job_id = _seed_case_with_children(repo, "feed0002")

    stats = gc_sweep(
        repo=repo, settings=_settings(tmp_path), uploads_dir=tmp_path / "uploads", artifacts_dir=tmp_path / "artifacts"
    )

    assert stats["orphaned_rows_deleted"] == 0
    case = repo.get_case("feed0002")
    assert case is not None
    assert len(case.analyses) == 1
    assert len(case.notes) == 1
    assert case.tags == ["soar:tines"]
    assert repo.get_analysis(analysis_id) is not None
    assert repo.get_job(job_id) is not None
    assert [r["value"] for r in query_iocs(repo, IOCFilter())] == ["203.0.113.7"]


# ---------------------------------------------------------------------------
# Reports-dir GC sweep
# ---------------------------------------------------------------------------


def test_gc_sweeps_old_report_pdfs(tmp_path):
    """GC must delete expired cached PDFs (and .pdf.tmp from crashed renders)
    while leaving fresh ones alone; pdfs_deleted counter must reflect the count."""
    reports = tmp_path / "reports"
    reports.mkdir()

    old_pdf = reports / "case_abc123.pdf"
    old_pdf.write_bytes(b"%PDF-1.4 old")
    old_tmp = reports / "case_xyz789.pdf.tmp"
    old_tmp.write_bytes(b"partial render")
    fresh_pdf = reports / "case_def456.pdf"
    fresh_pdf.write_bytes(b"%PDF-1.4 fresh")

    # Backdate the old files past artifact_ttl_days (2 in _settings)
    ten_days_ago = (datetime.now() - timedelta(days=10)).timestamp()
    os.utime(old_pdf, (ten_days_ago, ten_days_ago))
    os.utime(old_tmp, (ten_days_ago, ten_days_ago))

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    settings = _settings(tmp_path)

    stats = gc_sweep(
        repo=repo,
        settings=settings,
        uploads_dir=tmp_path / "uploads",
        artifacts_dir=tmp_path / "artifacts",
        reports_dir=reports,
    )

    assert stats["pdfs_deleted"] == 2
    assert not old_pdf.exists()
    assert not old_tmp.exists()
    assert fresh_pdf.exists()


def test_gc_uses_independent_case_capture_and_carved_ttls(tmp_path, monkeypatch):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    repo.create_case(Case(id="old-case", title="saved analysis"))
    repo.create_case(Case(id="new-case", title="recent analysis"))
    old_time = (datetime.now() - timedelta(days=10)).timestamp()
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE cases SET updated_at=? WHERE id='old-case'",
            (datetime.fromtimestamp(old_time).isoformat(),),
        )

    uploads = tmp_path / "uploads"
    uploads.mkdir()
    old_capture = uploads / "old.pcap"
    old_capture.write_bytes(b"pcap")
    carved = tmp_path / "carved"
    carved.mkdir()
    old_run = carved / "old-run"
    old_run.mkdir()
    (old_run / "payload.bin").write_bytes(b"payload")
    os.utime(old_capture, (old_time, old_time))
    os.utime(old_run, (old_time, old_time))

    monkeypatch.setenv("PCAP_HUNTER_CASE_TTL_DAYS", "5")
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_TTL_DAYS", "0")
    monkeypatch.setenv("PCAP_HUNTER_CARVED_TTL_DAYS", "2")
    stats = gc_sweep(repo, _settings(tmp_path), uploads, carved)

    assert stats["cases_deleted"] == 1
    assert repo.get_case("old-case") is None
    assert repo.get_case("new-case") is not None
    assert stats["pcaps_deleted"] == 0 and old_capture.exists()
    assert stats["artifacts_deleted"] == 1 and not old_run.exists()


def test_gc_preserve_saved_data_keeps_cases_but_reaps_raw_files(tmp_path, monkeypatch):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    repo.create_case(Case(id="saved-case", title="saved analysis"))
    old_time = (datetime.now() - timedelta(days=10)).timestamp()
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE cases SET updated_at=? WHERE id='saved-case'",
            (datetime.fromtimestamp(old_time).isoformat(),),
        )
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    old_capture = uploads / "old.pcap"
    old_capture.write_bytes(b"pcap")
    os.utime(old_capture, (old_time, old_time))

    monkeypatch.setenv("PCAP_HUNTER_PRESERVE_SAVED_DATA", "1")
    monkeypatch.setenv("PCAP_HUNTER_CASE_TTL_DAYS", "1")
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_TTL_DAYS", "1")
    stats = gc_sweep(repo, _settings(tmp_path), uploads, tmp_path / "carved")

    assert stats["cases_deleted"] == 0
    assert repo.get_case("saved-case") is not None
    assert stats["pcaps_deleted"] == 1 and not old_capture.exists()


def test_gc_zero_ttls_keep_cases_captures_and_carved_files(tmp_path, monkeypatch):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    repo.create_case(Case(id="saved-case", title="saved analysis"))
    old_time = (datetime.now() - timedelta(days=10)).timestamp()
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE cases SET updated_at=? WHERE id='saved-case'",
            (datetime.fromtimestamp(old_time).isoformat(),),
        )
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    old_capture = uploads / "old.pcap"
    old_capture.write_bytes(b"pcap")
    carved = tmp_path / "carved"
    carved.mkdir()
    old_payload = carved / "payload.bin"
    old_payload.write_bytes(b"payload")
    for path in (old_capture, old_payload):
        os.utime(path, (old_time, old_time))

    monkeypatch.setenv("PCAP_HUNTER_CASE_TTL_DAYS", "0")
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_TTL_DAYS", "0")
    monkeypatch.setenv("PCAP_HUNTER_CARVED_TTL_DAYS", "0")
    stats = gc_sweep(repo, _settings(tmp_path), uploads, carved)

    assert stats["cases_deleted"] == 0 and repo.get_case("saved-case") is not None
    assert stats["pcaps_deleted"] == 0 and old_capture.exists()
    assert stats["artifacts_deleted"] == 0 and old_payload.exists()


def test_gc_keeps_old_case_with_recent_analysis_or_active_job(tmp_path, monkeypatch):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    repo.create_case(Case(id="recent-analysis", title="recent analysis"))
    repo.save_analysis(Analysis(case_id="recent-analysis", pcap_path="capture.pcap"))
    repo.create_case(Case(id="active-job", title="active job"))
    repo.create_job(Job(case_id="active-job", pcap_path="capture.pcap"))
    old = (datetime.now() - timedelta(days=10)).isoformat()
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE cases SET updated_at=?", (old,))

    monkeypatch.setenv("PCAP_HUNTER_CASE_TTL_DAYS", "1")
    stats = gc_sweep(repo, _settings(tmp_path), tmp_path / "uploads", tmp_path / "carved")

    assert stats["cases_deleted"] == 0
    assert repo.get_case("recent-analysis") is not None
    assert repo.get_case("active-job") is not None


def test_gc_compares_recent_utc_analysis_against_utc_cutoff(tmp_path, monkeypatch):
    """An UTC+8 server must not expire a case with a 19-hour-old UTC analysis."""
    utc_now = datetime.now(UTC)

    class UTCPlusEightClock(datetime):
        @classmethod
        def now(cls, tz=None):
            if tz is None:
                return (utc_now + timedelta(hours=8)).replace(tzinfo=None)
            return utc_now.astimezone(tz)

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="recent UTC analysis"))
    repo.save_analysis(Analysis(case_id=case_id, pcap_path="capture.pcap", analyzed_at=utc_now - timedelta(hours=19)))
    old_local = (utc_now - timedelta(days=3) + timedelta(hours=8)).replace(tzinfo=None)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE cases SET updated_at=? WHERE id=?", (old_local.isoformat(), case_id))

    monkeypatch.setattr(gc, "datetime", UTCPlusEightClock)
    monkeypatch.setenv("PCAP_HUNTER_CASE_TTL_DAYS", "1")
    stats = gc_sweep(repo, _settings(tmp_path), tmp_path / "uploads", tmp_path / "carved")

    assert stats["cases_deleted"] == 0
    assert repo.get_case(case_id) is not None


def test_gc_keeps_case_after_report_rewrite(tmp_path, monkeypatch):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="rewritten report"))
    old = datetime.now(UTC) - timedelta(days=10)
    analysis = Analysis(id="report-rewrite", case_id=case_id, pcap_path="capture.pcap", analyzed_at=old, report="old")
    repo.save_analysis(analysis)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE cases SET updated_at=? WHERE id=?", (old.isoformat(), case_id))
    repo.save_analysis(replace(analysis, report="rewritten today"))
    with closing(repo._get_conn()) as conn, conn:
        assert conn.execute("SELECT report_updated_at FROM analyses WHERE id=?", (analysis.id,)).fetchone()[0]
    monkeypatch.setenv("PCAP_HUNTER_CASE_TTL_DAYS", "1")

    stats = gc_sweep(repo, _settings(tmp_path), tmp_path / "uploads", tmp_path / "carved")

    assert stats["cases_deleted"] == 0
    assert repo.get_case(case_id) is not None


@pytest.mark.parametrize("fresh_activity", ["case", "analysis", "note", "report", "job"])
def test_gc_rechecks_case_after_second_connection_writes(tmp_path, monkeypatch, fresh_activity):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="concurrent work"))
    old = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    now = datetime.now(UTC).isoformat()
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE cases SET updated_at=? WHERE id=?", (old, case_id))
        if fresh_activity == "report":
            conn.execute(
                "INSERT INTO analyses (id, case_id, pcap_path, analyzed_at) VALUES (?,?,?,?)",
                ("old-analysis", case_id, "capture.pcap", old),
            )

    original_get_conn = repo._get_conn
    interleaved = False

    class CandidateConnection:
        def __init__(self, conn):
            self.conn = conn

        def __getattr__(self, name):
            return getattr(self.conn, name)

        def close(self):
            self.conn.close()
            writer = original_get_conn()
            try:
                if fresh_activity == "case":
                    writer.execute("UPDATE cases SET updated_at=? WHERE id=?", (now, case_id))
                elif fresh_activity == "analysis":
                    writer.execute(
                        "INSERT INTO analyses (id, case_id, pcap_path, analyzed_at) VALUES (?,?,?,?)",
                        ("new-analysis", case_id, "capture.pcap", now),
                    )
                elif fresh_activity == "note":
                    writer.execute(
                        "INSERT INTO notes (case_id, content, created_at) VALUES (?,?,?)", (case_id, "new", now)
                    )
                elif fresh_activity == "report":
                    writer.execute("UPDATE analyses SET report_updated_at=? WHERE id='old-analysis'", (now,))
                else:
                    writer.execute(
                        "INSERT INTO jobs (id, case_id, pcap_path, status) VALUES (?,?,?,?)",
                        ("active", case_id, "capture.pcap", "queued"),
                    )
                writer.commit()
            finally:
                writer.close()

    def interleaving_get_conn():
        nonlocal interleaved
        conn = original_get_conn()
        if not interleaved:
            interleaved = True
            return CandidateConnection(conn)
        return conn

    monkeypatch.setattr(repo, "_get_conn", interleaving_get_conn)
    assert gc._gc_old_cases(repo, 1) == 0
    assert repo.get_case(case_id) is not None


def test_gc_checks_and_deletes_under_one_writer_lock(tmp_path, monkeypatch):
    db_path = tmp_path / "t.db"
    repo = CaseRepository(db_path=str(db_path))
    case_id = repo.create_case(Case(title="expired"))
    old = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE cases SET updated_at=? WHERE id=?", (old, case_id))
    original_delete_rows = repo._delete_case_rows
    lock_observed = False

    def delete_with_competing_writer(conn, selected_id):
        nonlocal lock_observed
        with closing(sqlite3.connect(str(db_path), timeout=0.1)) as writer, writer:
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                writer.execute("UPDATE cases SET title='late edit' WHERE id=?", (selected_id,))
            lock_observed = True
        return original_delete_rows(conn, selected_id)

    monkeypatch.setattr(repo, "_delete_case_rows", delete_with_competing_writer)
    assert gc._gc_old_cases(repo, 1) == 1
    assert lock_observed
    assert repo.get_case(case_id) is None


def test_gc_normalizes_utc_report_rewrite_on_utc_plus_eight_host(tmp_path, monkeypatch):
    utc_now = datetime.now(UTC)

    class UTCPlusEightClock(datetime):
        @classmethod
        def now(cls, tz=None):
            if tz is None:
                return (utc_now + timedelta(hours=8)).replace(tzinfo=None)
            return utc_now.astimezone(tz)

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="recent UTC report"))
    old = utc_now - timedelta(days=3)
    analysis_id = repo.save_analysis(Analysis(case_id=case_id, pcap_path="capture.pcap", analyzed_at=old))
    old_local = (old + timedelta(hours=8)).replace(tzinfo=None)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE cases SET updated_at=? WHERE id=?", (old_local.isoformat(), case_id))
        conn.execute(
            "UPDATE analyses SET report_updated_at=? WHERE id=?",
            ((utc_now - timedelta(hours=19)).isoformat(), analysis_id),
        )
    monkeypatch.setattr(gc, "datetime", UTCPlusEightClock)
    assert gc._gc_old_cases(repo, 1) == 0
    assert repo.get_case(case_id) is not None


def test_gc_legacy_artifact_ttl_matches_runner_pruning(tmp_path, monkeypatch):
    from app.pipeline.runner import _carved_run_retention_seconds, _prune_stale_run_dirs

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    carved = tmp_path / "carved"
    carved.mkdir()
    old_run = carved / "old-run"
    old_run.mkdir()
    old = (datetime.now(UTC) - timedelta(days=31)).timestamp()
    os.utime(old_run, (old, old))
    monkeypatch.delenv("PCAP_HUNTER_CARVED_TTL_DAYS", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_API_ARTIFACT_TTL_DAYS", "0")

    stats = gc_sweep(repo, _settings(tmp_path), tmp_path / "uploads", carved)
    if _carved_run_retention_seconds():
        _prune_stale_run_dirs(carved, _carved_run_retention_seconds())
    assert stats["artifacts_deleted"] == 0
    assert old_run.exists()

    monkeypatch.setenv("PCAP_HUNTER_API_ARTIFACT_TTL_DAYS", "7")
    stats = gc_sweep(repo, _settings(tmp_path), tmp_path / "uploads", carved)
    assert stats["artifacts_deleted"] == 1
    assert not old_run.exists()


def test_api_gc_loop_still_sweeps_raw_files_when_cases_are_preserved(tmp_path, monkeypatch):
    from app.api import deps, gc

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    old_capture = uploads / "old.pcap"
    old_capture.write_bytes(b"pcap")
    old_time = (datetime.now() - timedelta(days=10)).timestamp()
    os.utime(old_capture, (old_time, old_time))
    monkeypatch.setenv("PCAP_HUNTER_PRESERVE_SAVED_DATA", "1")
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_TTL_DAYS", "1")
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(uploads))
    monkeypatch.setenv("PCAP_HUNTER_API_ARTIFACTS_DIR", str(tmp_path / "carved"))
    monkeypatch.setattr(deps, "get_repo", lambda: repo)
    monkeypatch.setattr(api_app, "get_settings", lambda: _settings(tmp_path))
    observed = []
    real_sweep = gc.gc_sweep

    def sweep(*args, **kwargs):
        observed.append(real_sweep(*args, **kwargs))

    async def stop_after_sweep(_seconds):
        raise RuntimeError("stop_gc_test")

    monkeypatch.setattr(gc, "gc_sweep", sweep)
    monkeypatch.setattr(api_app.asyncio, "sleep", stop_after_sweep)
    with pytest.raises(RuntimeError, match="stop_gc_test"):
        asyncio.run(api_app._gc_loop())

    assert observed[0]["pcaps_deleted"] == 1
    assert not old_capture.exists()


def test_api_gc_loop_uses_custom_data_root_from_another_working_directory(tmp_path, monkeypatch):
    from app.api import deps

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    data_root = tmp_path / "custom-data"
    uploads = data_root / "api_uploads"
    uploads.mkdir(parents=True)
    old_capture = uploads / "expired.pcap"
    old_capture.write_bytes(b"pcap")
    old_time = (datetime.now() - timedelta(days=10)).timestamp()
    os.utime(old_capture, (old_time, old_time))
    working_dir = tmp_path / "operator"
    working_dir.mkdir()
    monkeypatch.chdir(working_dir)
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(data_root))
    monkeypatch.setenv("PCAP_HUNTER_PRESERVE_SAVED_DATA", "1")
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_TTL_DAYS", "1")
    monkeypatch.delenv("PCAP_HUNTER_API_UPLOADS_DIR", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_API_ARTIFACTS_DIR", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_API_REPORTS_DIR", raising=False)
    monkeypatch.setattr(deps, "get_repo", lambda: repo)
    monkeypatch.setattr(api_app, "get_settings", lambda: _settings(tmp_path))

    async def stop_after_sweep(_seconds):
        raise RuntimeError("stop_gc_test")

    monkeypatch.setattr(api_app.asyncio, "sleep", stop_after_sweep)
    with pytest.raises(RuntimeError, match="stop_gc_test"):
        asyncio.run(api_app._gc_loop())

    assert not old_capture.exists()


def test_negative_legacy_capture_ttl_preserves_files(tmp_path, monkeypatch):
    monkeypatch.delenv("PCAP_HUNTER_CAPTURE_TTL_DAYS", raising=False)
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    capture = uploads / "old.pcap"
    capture.write_bytes(b"pcap")
    old_time = (datetime.now() - timedelta(days=10)).timestamp()
    os.utime(capture, (old_time, old_time))

    settings = replace(_settings(tmp_path), pcap_ttl_days=-1)
    stats = gc_sweep(repo, settings, uploads, tmp_path / "carved")

    assert stats["pcaps_deleted"] == 0
    assert capture.exists()


def test_negative_retention_preserves_fresh_jobs_and_files(tmp_path, monkeypatch):
    for category in ("JOB", "ARTIFACT", "PCAP"):
        monkeypatch.setenv(f"PCAP_HUNTER_API_{category}_TTL_DAYS", "-1")
    settings = APISettings.from_env()
    assert (settings.job_ttl_days, settings.artifact_ttl_days, settings.pcap_ttl_days) == (0, 0, 0)
    repo = CaseRepository(str(tmp_path / "db"))
    file = tmp_path / "reports" / "case.pdf"
    file.parent.mkdir()
    file.write_bytes(b"%PDF")
    job = repo.create_job(Job(case_id=repo.create_case(Case(title="Saved")), pcap_path="case.pcap"))
    repo.update_job_status(job, JobStatus.DONE)
    assert gc._gc_files(file.parent, -1) == gc._gc_old_jobs(repo, -1) == 0
    assert file.is_file() and repo.get_job(job) is not None


def _publish_feed_stix(repo: CaseRepository) -> dict[tuple[str, str], str]:
    """Publish the STIX feed page as ``/iocs.stix`` does; return ``{(indicator_id, ioc_type): value}``."""
    from app.api.feed import publish_stix_versions
    from app.api.routers.iocs import _stix_indicators

    rows = query_iocs(repo, IOCFilter())
    indicators = _stix_indicators(rows)  # every row here has a STIX pattern, so the lists align
    publish_stix_versions(repo, indicators)
    return {
        (indicator["id"], ioc_type): row["value"] for row, (ioc_type, indicator) in zip(rows, indicators, strict=True)
    }


def _ledger_values(repo: CaseRepository, published: dict[tuple[str, str], str]) -> set[str]:
    conn = repo._get_conn()
    try:
        return {
            published[(row[0], row[1])] for row in conn.execute("SELECT indicator_id, ioc_type FROM ioc_stix_versions")
        }
    finally:
        conn.close()


def _save_iocs(repo: CaseRepository, case_id: str, *iocs: IOC) -> None:
    if repo.get_case(case_id) is None:
        repo.create_case(Case(id=case_id, title=case_id))
    repo.save_analysis(Analysis(case_id=case_id, pcap_path=f"/tmp/{case_id}.pcap", iocs=list(iocs)))


def test_case_delete_and_clear_all_prune_stix_versions_no_ioc_still_holds(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    _save_iocs(
        repo,
        "casea001",
        IOC(ioc_type=IOCType.DOMAIN, value="shared.example", severity=Severity.HIGH),
        IOC(ioc_type=IOCType.DOMAIN, value="only-a.example"),
        IOC(ioc_type=IOCType.IP, value="203.0.113.7"),
    )
    _save_iocs(repo, "caseb001", IOC(ioc_type=IOCType.DOMAIN, value="shared.example"))
    published = _publish_feed_stix(repo)
    assert _ledger_values(repo, published) == {"shared.example", "only-a.example", "203.0.113.7"}

    assert repo.delete_case("casea001")
    # The indicator case B still holds keeps its version; the two only case A held go.
    assert _ledger_values(repo, published) == {"shared.example"}

    assert repo.clear_all()
    assert _ledger_values(repo, published) == set()


def test_gc_prunes_stix_versions_left_without_an_ioc(tmp_path):
    """Ledger rows an older ``delete_case`` left behind are removed; live indicators keep their versions."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    _save_iocs(repo, "keep0001", IOC(ioc_type=IOCType.DOMAIN, value="live.example"))
    _save_iocs(repo, "gone0001", IOC(ioc_type=IOCType.DOMAIN, value="gone.example"))
    published = _publish_feed_stix(repo)
    conn = repo._get_conn()
    try:  # the pre-pruning delete removed the IOC rows and left the ledger row
        conn.execute("DELETE FROM iocs WHERE value='gone.example'")
        conn.commit()
    finally:
        conn.close()

    stats = gc_sweep(repo, _settings(tmp_path), tmp_path / "uploads", tmp_path / "artifacts")

    assert stats["stix_versions_pruned"] == 1
    assert _ledger_values(repo, published) == {"live.example"}
    assert (
        gc_sweep(repo, _settings(tmp_path), tmp_path / "uploads", tmp_path / "artifacts")["stix_versions_pruned"] == 0
    )
