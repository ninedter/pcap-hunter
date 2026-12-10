# tests/test_jobs_schema.py
"""Schema-level tests for the jobs table."""

from __future__ import annotations

import json
from contextlib import closing

import app.database.models as database_models
from app.database.models import Job, JobKind, JobStatus
from app.database.repository import CaseRepository
from app.pipeline.runner import PipelineResult


def test_jobs_table_exists(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "test.db"))
    conn = repo._get_conn()
    try:
        row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='jobs'").fetchone()
    finally:
        conn.close()
    assert row is not None, "jobs table should exist"


def test_cases_has_source_column(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "test.db"))
    conn = repo._get_conn()
    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(cases)").fetchall()]
    finally:
        conn.close()
    assert "source" in cols, "cases.source column should exist for ui/api distinction"


def test_jobs_table_columns(tmp_path):
    """Verify the jobs table has all expected columns."""
    repo = CaseRepository(db_path=str(tmp_path / "test.db"))
    conn = repo._get_conn()
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
    finally:
        conn.close()
    expected = {
        "id",
        "case_id",
        "pcap_path",
        "options_json",
        "status",
        "progress_stage",
        "progress_done",
        "progress_total",
        "submitted_at",
        "started_at",
        "finished_at",
        "heartbeat_at",
        "error_code",
        "error_detail",
        "result_json",
    }
    assert expected.issubset(cols), f"Missing columns: {expected - cols}"


def test_analyses_has_session_artifacts_column(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "test.db"))
    conn = repo._get_conn()
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(analyses)").fetchall()}
    finally:
        conn.close()
    assert "session_artifacts_json" in cols


def test_job_kind_round_trip(tmp_path):
    repo = CaseRepository(str(tmp_path / "jobs.db"))
    job_id = repo.create_job(Job(case_id="case", pcap_path="capture.pcap", kind=JobKind.LLM_REPORT))
    assert repo.get_job(job_id).kind is JobKind.LLM_REPORT


def test_new_job_options_are_flat_versioned_and_hydrate_without_metadata(tmp_path):
    repo = CaseRepository(str(tmp_path / "jobs.db"))
    options = {"_agent_id": "a_1", "pyshark_packet_limit": 0}
    job_id = repo.create_job(Job(case_id="case", pcap_path="capture.pcap", options_json=json.dumps(options)))
    with closing(repo._get_conn()) as conn, conn:
        stored = json.loads(conn.execute("SELECT options_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0])
    assert stored == options | {"schema_version": 1}
    assert json.loads(repo.get_job(job_id).options_json) == options


def test_job_results_are_flat_versioned_and_hydrate_without_metadata(tmp_path):
    repo = CaseRepository(str(tmp_path / "jobs.db"))
    job_id = repo.create_job(Job(case_id="case", pcap_path="capture.pcap"))
    payload = {"analysis_id": "a1", "case_id": "case"}
    assert repo.complete_job(job_id, json.dumps(payload).encode("utf-8"))

    with closing(repo._get_conn()) as conn, conn:
        stored = json.loads(conn.execute("SELECT result_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0])
    assert stored == payload | {"schema_version": 1, "kind": "analysis"}
    assert json.loads(repo.get_job(job_id).result_json) == payload

    status_job_id = repo.create_job(Job(case_id="case", pcap_path="capture.pcap", kind=JobKind.LLM_REPORT))
    assert repo.update_job_status(status_job_id, JobStatus.DONE, result_json=b'{"ok":true}')
    with closing(repo._get_conn()) as conn, conn:
        stored = json.loads(conn.execute("SELECT result_json FROM jobs WHERE id=?", (status_job_id,)).fetchone()[0])
    assert stored == {"ok": True, "schema_version": 1, "kind": "llm_report"}
    assert json.loads(repo.get_job(status_job_id).result_json) == {"ok": True}

    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE jobs SET result_json=? WHERE id=?", (b'{"legacy":true}', status_job_id))
    assert json.loads(repo.get_job(status_job_id).result_json) == {"legacy": True}


def test_large_pipeline_result_finalizes_and_legacy_listing_is_lazy(tmp_path, monkeypatch):
    detections = [
        {
            "query": f"{index:06d}.example.invalid",
            "source": "zeek_dns",
            "score": 0.98,
            "reason": "Unusually long encoded DNS label with repeated outbound queries and high entropy " * 2,
        }
        for index in range(170_000)
    ]
    result = PipelineResult(
        case_id="case", analysis_id="analysis", packet_count=170_000, dns_analysis={"suspicious_queries": detections}
    )
    raw = json.dumps(result.to_dict(), separators=(",", ":")).encode("utf-8")
    assert len(raw) > 32 * 1024 * 1024

    repo = CaseRepository(str(tmp_path / "jobs.db"))
    job_id = repo.create_job(Job(case_id="case", pcap_path="capture.pcap"))
    assert repo.complete_job(job_id, raw)
    assert repo.get_job(job_id).status is JobStatus.DONE
    with closing(repo._get_conn()) as conn, conn:
        stored = conn.execute("SELECT result_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0]
        assert json.loads(stored)["schema_version"] == 1
        conn.execute("UPDATE jobs SET result_json=? WHERE id=?", (raw, job_id))

    original_decode = database_models.decode_blob

    def no_result_decode(kind, payload, **kwargs):
        if kind == "job_result":
            raise AssertionError("job listing parsed a terminal result")
        return original_decode(kind, payload, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(database_models, "decode_blob", no_result_decode)
        listed = repo.list_jobs(case_id="case")
    assert len(listed) == 1 and listed[0].status is JobStatus.DONE
    assert len(json.loads(repo.get_job(job_id).result_json)["dns_analysis"]["suspicious_queries"]) == 170_000
