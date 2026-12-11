# tests/api/test_queue.py
"""Tests for the JobQueue interface and InProcessJobQueue."""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import shutil
import time
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import app.api.queue as queue_mod
from app.api.queue import (
    WARNING_OSINT_NOT_CONFIGURED,
    WARNING_YARA_FAILED,
    InProcessJobQueue,
    JobQueue,
    JobSubmission,
    QueueFullError,
    _worker_run,
    cancel_queued_job,
    recover_stale_running_jobs,
)
from app.contracts.llm import CitedReport
from app.database.models import Analysis, Case, CaseStatus, Job, JobKind, JobStatus, Severity
from app.database.repository import CaseRepository


@pytest.fixture(autouse=True)
def _explicit_host_execution(monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: False)


def _fake_cited_report(summary, kwargs):
    return CitedReport(
        outcome="fallback",
        summary=summary,
        claims=[],
        snapshot_id=kwargs["snapshot_id"],
        prompted_evidence_count=len(kwargs["evidence_records"]),
    )


@pytest.fixture
def deadline_clock(monkeypatch):
    from app.pipeline import progress

    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: clock.now))
    return clock


def test_jobqueue_is_abstract():
    assert hasattr(JobQueue, "enqueue")
    assert hasattr(JobQueue, "shutdown")


def test_job_submission_has_required_fields():
    sub = JobSubmission(
        case_id="abc12345",
        pcap_path="/tmp/x.pcap",
        options={"osint_enabled": True},
    )
    assert sub.case_id == "abc12345"
    assert sub.options["osint_enabled"] is True
    assert sub.kind == JobKind.ANALYSIS


def test_dispatch_rejects_job_kind_mismatch_without_submitting_to_pool(tmp_path, monkeypatch):
    class FakeExecutor:
        def __init__(self, **kwargs):
            self.submitted = []

        def submit(self, *args):
            self.submitted.append(args)

        def shutdown(self, **kwargs):
            pass

    monkeypatch.setattr(queue_mod, "ProcessPoolExecutor", FakeExecutor)
    repo = CaseRepository(db_path=str(tmp_path / "jobs.db"))
    case_id = repo.create_case(Case(title="kind"))
    queue = InProcessJobQueue(repo, max_workers=1)
    try:
        job_id = repo.create_job(
            Job(
                case_id=case_id,
                pcap_path="capture.pcap",
                kind=JobKind.ANALYSIS,
                options_json=json.dumps({"_job_type": "llm_report", "_analysis_id": "other"}),
            )
        )
        queue.dispatch(job_id)
        assert repo.get_job(job_id).error_code == "job_kind_mismatch"
        assert queue._executor.submitted == []

        unknown_id = repo.create_job(Job(case_id=case_id, pcap_path="capture.pcap", kind=JobKind.UNKNOWN))
        queue.dispatch(unknown_id)
        assert repo.get_job(unknown_id).error_code == "unknown_job_kind"
        assert queue._executor.submitted == []
    finally:
        queue.shutdown(wait=False)


def test_worker_rejects_unknown_kind_with_explicit_error(tmp_path, monkeypatch):
    from app.api.queue import _worker_run
    from app.database.models import Case, Job, JobKind, JobStatus
    from app.database.repository import CaseRepository

    repo = CaseRepository(db_path=str(tmp_path / "jobs.db"))
    case_id = repo.create_case(Case(title="unknown kind"))
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    job_id = repo.create_job(Job(case_id=case_id, pcap_path=str(capture), kind=JobKind.UNKNOWN))
    monkeypatch.setattr(
        "app.pipeline.runner.run_pipeline", lambda **_kwargs: pytest.fail("unknown job reached pipeline")
    )

    _worker_run(job_id, str(repo._db_path), str(capture), {})

    failed = repo.get_job(job_id)
    assert failed.status == JobStatus.FAILED
    assert failed.error_code == "unknown_job_kind"


FIXTURE_PCAP = pathlib.Path(__file__).parent.parent / "fixtures" / "tiny.pcap"


class _TinyTsharkOutput:
    """``subprocess.Popen`` stand-in printing the rows TShark 5.0 prints for ``tiny.pcap``.

    Twenty TCP SYNs from 10.0.0.1:12345+i to 10.0.0.2:80, one a second (see fixtures/_make_tiny.py).
    """

    def __init__(self, *args, **kwargs):
        self.stdout = iter(
            "\t".join(
                [
                    f"{1767225600 + i}.000000000",
                    "10.0.0.1",
                    "10.0.0.2",
                    "",
                    "",
                    str(12345 + i),
                    "80",
                    "",
                    "",
                    "eth:ethertype:ip:tcp",
                    "00:00:00:00:00:01",
                    "00:00:00:00:00:02",
                    "54",
                    str(i + 1),
                ]
            )
            + "\n"
            for i in range(20)
        )
        self.stderr = None
        self.returncode = 0

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


@pytest.fixture
def tiny_packet_stages(monkeypatch):
    """Run the packet count and the packet pass on ``tiny.pcap`` without a TShark on the host.

    The real parser reads simulated TShark rows, so the persisted analysis does not depend on which
    TShark (if any) the host has. It runs here, before the worker starts Zeek and carving threads,
    so the ``Popen`` stand-in never reaches them.
    """
    import app.pipeline.runner as runner_mod
    from app.pipeline import pyshark_pass

    with (
        patch.object(pyshark_pass, "find_bin", return_value="/usr/bin/tshark"),
        patch("subprocess.Popen", _TinyTsharkOutput),
    ):
        features = pyshark_pass.parse_pcap_pyshark(str(FIXTURE_PCAP), limit_packets=None, phase=None, total_packets=20)
    assert features["parse_stats"]["scan_complete"] is True
    assert sum(flow["count"] for flow in features["flows"]) == 20
    monkeypatch.setattr(runner_mod, "count_packets_fast", lambda *args, **kwargs: 20)
    monkeypatch.setattr(runner_mod, "parse_pcap_pyshark", lambda *args, **kwargs: copy.deepcopy(features))


def _socket_free_worker(*args, **kwargs):
    with patch("app.security.capture_guard.docker_socket_present", return_value=False):
        _worker_run(*args, **kwargs)


@pytest.mark.skipif(not FIXTURE_PCAP.exists(), reason="tests/fixtures/tiny.pcap not present")
def test_inprocess_queue_runs_a_job(tmp_path, monkeypatch):
    """Submit a real (tiny) pcap through the queue and verify the job lands in DONE."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))

    monkeypatch.setattr("app.services.job_worker._worker_run", _socket_free_worker)
    queue = InProcessJobQueue(repo=repo, max_workers=1, queue_depth=10)
    try:
        job_id = queue.enqueue(
            JobSubmission(
                case_id=case_id,
                pcap_path=str(FIXTURE_PCAP),
                options={
                    "osint_enabled": False,
                    "do_yara": False,
                    "do_carve": False,
                    "pyshark_packet_limit": 50,
                },
            )
        )

        deadline = time.time() + 60
        while time.time() < deadline:
            j = repo.get_job(job_id)
            if j and j.status in (JobStatus.DONE, JobStatus.FAILED):
                break
            time.sleep(0.5)

        j = repo.get_job(job_id)
        assert j.status == JobStatus.DONE, f"expected DONE, got {j.status}: {j.error_detail}"
    finally:
        queue.shutdown(wait=True)


def test_inprocess_queue_rejects_when_full(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))

    queue = InProcessJobQueue(repo=repo, max_workers=1, queue_depth=1)
    try:
        # Pre-fill with a queued job
        repo.create_job(Job(case_id=case_id, pcap_path="/tmp/dummy.pcap"))

        with pytest.raises(QueueFullError):
            queue.enqueue(JobSubmission(case_id=case_id, pcap_path="/tmp/dummy2.pcap"))
    finally:
        queue.shutdown(wait=False)


def test_recover_stale_running_jobs_marks_them_failed(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    repo.update_job_status(job_id, JobStatus.RUNNING)

    # Force stale heartbeat
    conn = repo._get_conn()
    try:
        old = (datetime.now() - timedelta(minutes=5)).isoformat()
        conn.execute("UPDATE jobs SET heartbeat_at=? WHERE id=?", (old, job_id))
        conn.commit()
    finally:
        conn.close()

    n = recover_stale_running_jobs(repo, stale_after_seconds=120)
    assert n == 1

    j = repo.get_job(job_id)
    assert j.status == JobStatus.FAILED
    assert j.error_code == "interrupted_restart"


def test_recover_stale_does_nothing_for_fresh_jobs(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    repo.update_job_status(job_id, JobStatus.RUNNING)
    repo.touch_job_heartbeat(job_id)

    n = recover_stale_running_jobs(repo, stale_after_seconds=120)
    assert n == 0

    j = repo.get_job(job_id)
    assert j.status == JobStatus.RUNNING


def test_cancel_queued_job(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))

    ok = cancel_queued_job(repo, job_id)
    assert ok is True

    j = repo.get_job(job_id)
    assert j.status == JobStatus.CANCELLED


def test_cancel_running_job_returns_false(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    repo.update_job_status(job_id, JobStatus.RUNNING)

    ok = cancel_queued_job(repo, job_id)
    assert ok is False
    assert repo.get_job(job_id).status == JobStatus.RUNNING


@pytest.mark.skipif(not FIXTURE_PCAP.exists(), reason="tiny.pcap fixture missing")
def test_worker_persists_analysis_and_iocs(tmp_path, tiny_packet_stages):
    """_worker_run must save an Analysis row + IOCs and fill analysis_id in the blob."""
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0001", title="persist-test", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0001", pcap_path=str(FIXTURE_PCAP), options_json="{}"))

    _worker_run(job_id, db, str(FIXTURE_PCAP), {"osint_enabled": False})

    job = repo.get_job(job_id)
    assert job.status.value == "done"
    result = json.loads(job.result_json)
    assert result["analysis_id"], "worker must persist the analysis and report its id"

    analysis = repo.get_analysis(result["analysis_id"])
    assert analysis is not None
    assert analysis.case_id == "cafe0001"
    assert analysis.packet_count == 20
    assert analysis.pcap_hash and len(analysis.pcap_hash) == 64
    assert analysis.features.get("flows"), "features must be persisted"
    assert analysis.capture_metrics["egress"]["policy"] == "offline"
    perf = analysis.capture_metrics["perf"]
    assert perf["schema_version"] == 1
    assert perf["stages"]["pyshark_pass"]["bytes_read"] == FIXTURE_PCAP.stat().st_size
    assert perf == result["capture_metrics"]["perf"]
    assert analysis.session_artifacts["evidence_provenance"]["egress"]["rdns"]["lookups"] == 0

    case = repo.get_case("cafe0001")
    assert len(case.analyses) == 1, "case must show the persisted analysis"
    # tiny.pcap has 10.0.0.x endpoints -> extract_iocs yields ip IOCs
    assert analysis.iocs, "heuristic IOC extraction must run on the API path"


def test_worker_job_warns_when_existing_ja3_log_is_corrupt(tmp_path, monkeypatch):
    import app.pipeline.runner as runner_mod
    from app.pipeline.runner import PipelineResult

    log = tmp_path / "ssl.log"
    log.write_text("{broken json\n")
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="corrupt JA3"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path=str(capture), options_json="{}"))
    monkeypatch.setattr(
        runner_mod,
        "run_pipeline",
        lambda **_kwargs: PipelineResult(
            case_id=case_id,
            features={"flows": [], "artifacts": {"ips": [], "domains": [], "ja3": []}},
            zeek_log_paths={"ssl.log": str(log)},
        ),
    )

    _worker_run(job_id, str(repo._db_path), str(capture), {"egress_policy": "offline", "osint_enabled": False})

    result = json.loads(repo.get_job(job_id).result_json)
    saved = repo.get_analysis(result["analysis_id"])
    assert saved.session_artifacts["ja3_coverage"] == "unavailable"
    assert saved.session_artifacts["ja3_analysis"] == {}
    assert "ja3_unavailable" in saved.session_artifacts["pipeline_warnings"]
    assert "ja3_unavailable" in result["warnings"]


def test_persist_analysis_saves_correlation_signals_and_timeline(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from app.pipeline.runner import PipelineResult
    from app.web.state import _dashboard_state

    source = tmp_path / "capture.pcap"
    source.write_bytes(FIXTURE_PCAP.read_bytes())
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    repo.create_case(Case(id="saved-findings", title="saved findings"))
    job = Job(id="saved-job", case_id="saved-findings", pcap_path=str(source), options_json="{}")
    beacon = {"src": "10.0.0.1", "dst": "8.8.8.8", "dport": 443, "score": 0.9, "pkts": 20, "first_ts": 1700000000}
    result = PipelineResult(
        packet_count=20,
        features={"flows": [], "artifacts": {"ips": ["8.8.8.8"]}},
        beacon_df_records=[beacon],
    )

    queue_mod._persist_analysis(result, job, str(source), {}, None, repo)

    analysis = repo.get_analysis(result.analysis_id)
    assert analysis.correlations[0]["signals"][0]["name"] == "beacon_score"
    assert analysis.attack_timeline[0]["event_type"] == "c2_beacon"
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: SimpleNamespace(load=lambda: {}))
    chart_rows = _dashboard_state(analysis)["attack_timeline"]
    assert len(chart_rows) == 1
    assert chart_rows[0]["time"] == 0  # earliest observed event anchors a capture with no flow timestamps
    # The event carries the saved beacon finding's severity, as Findings and the Dashboard show it.
    (finding,) = [f for f in analysis.findings if f.detector == "beacon"]
    assert finding.severity == "high"
    assert chart_rows[0]["severity"] == 3
    assert chart_rows[0]["size"] > 0
    assert analysis.attack_timeline[0]["severity"] == finding.severity  # canonical PDF record remains unchanged


@pytest.mark.skipif(not FIXTURE_PCAP.exists(), reason="tiny.pcap fixture missing")
@pytest.mark.parametrize("expires_during_osint", [False, True])
def test_worker_runs_osint_when_enabled(tmp_path, monkeypatch, deadline_clock, expires_during_osint):
    """Worker saves OSINT even if the deadline interrupts provider enrichment."""
    captured = {}

    def fake_enrich(arts, keys, phase=None, **kwargs):
        captured["arts"] = arts
        captured["keys"] = keys
        if expires_during_osint:
            deadline_clock.now = kwargs["deadline"].expires_at
        return {"ips": {"8.8.8.8": {"vt": {}}}, "domains": {}, "ja3": {}}

    monkeypatch.setattr(queue_mod, "osint_enrich", fake_enrich)
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"VT_KEY": "x"})
    monkeypatch.setattr(
        queue_mod, "_bounded_rdns", lambda ips: ({}, {"lookups": 0, "skipped": 0, "cache_hits": 0, "timeouts": 0})
    )

    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0002", title="osint-test", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0002", pcap_path=str(FIXTURE_PCAP), options_json="{}"))

    _worker_run(job_id, db, str(FIXTURE_PCAP), {"osint_enabled": True})

    job = repo.get_job(job_id)
    result = json.loads(job.result_json)
    assert "osint" in result["stages_run"]
    assert captured["keys"] == {"VT_KEY": "x"}, "worker must pass the loaded provider keys to enrich"
    analysis = repo.get_analysis(result["analysis_id"])
    assert analysis.osint.get("ips") == {"8.8.8.8": {"vt": {}}}
    stage = analysis.capture_metrics["perf"]["stages"]["osint"]
    assert stage["partial"] is expires_during_osint
    assert ("job_deadline" in result["warnings"]) is expires_during_osint
    assert result["capture_metrics"]["perf"]["stages"]["osint"] == stage
    assert analysis.session_artifacts["evidence_provenance"]["egress"]["policy"] == "intel-only"


@pytest.mark.skipif(not FIXTURE_PCAP.exists(), reason="tiny.pcap fixture missing")
def test_worker_warns_when_osint_enabled_but_unconfigured(tmp_path, monkeypatch):
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {})
    monkeypatch.setattr(
        queue_mod, "_bounded_rdns", lambda ips: ({}, {"lookups": 0, "skipped": 0, "cache_hits": 0, "timeouts": 0})
    )

    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0003", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0003", pcap_path=str(FIXTURE_PCAP), options_json="{}"))

    _worker_run(job_id, db, str(FIXTURE_PCAP), {"osint_enabled": True})

    result = json.loads(repo.get_job(job_id).result_json)
    assert WARNING_OSINT_NOT_CONFIGURED in result["warnings"]


def test_rdns_is_persisted_without_osint_provider_keys(tmp_path, monkeypatch):
    from app.pipeline.runner import PipelineResult

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    result = PipelineResult(features={"artifacts": {"ips": ["8.8.8.8"]}})
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {})
    monkeypatch.setattr(
        queue_mod,
        "_bounded_rdns",
        lambda ips: ({"8.8.8.8": "dns.google"}, {"lookups": 1, "skipped": 0, "cache_hits": 0, "timeouts": 0}),
    )

    osint = queue_mod._run_osint_stage(result, {"osint_enabled": True}, "missing-job", repo)

    assert osint["ips"]["8.8.8.8"]["ptr"] == "dns.google"


def test_osint_top_n_zero_enriches_every_public_capture_ip(monkeypatch):
    from app.pipeline.runner import PipelineResult

    public_ips = [f"8.8.4.{part}" for part in range(1, 62)]
    flows = [
        {
            "src": "10.0.0.1",
            "dst": ip,
            "sport": 50000 + index,
            "dport": 443,
            "proto": "TCP",
            "count": 2,
            "bytes": 128,
            "first_ts": 1_700_000_000,
            "last_ts": 1_700_000_001,
        }
        for index, ip in enumerate(public_ips)
    ]
    result = PipelineResult(
        case_id="top-n-zero",
        features={"flows": flows, "artifacts": {"ips": public_ips, "domains": [], "ja3": []}},
    )
    enriched = []

    def fake_enrich(artifacts, _keys, **_kwargs):
        enriched.extend(artifacts["ips"])
        return {"ips": {ip: {} for ip in artifacts["ips"]}, "domains": {}, "ja3": {}}

    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"VT_KEY": "inert-test-key"})
    monkeypatch.setattr(queue_mod, "osint_enrich", fake_enrich)
    monkeypatch.setattr(queue_mod, "_update_manual_stage", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        queue_mod,
        "_bounded_rdns",
        lambda ips: ({}, {"lookups": 0, "skipped": len(ips), "cache_hits": 0, "timeouts": 0}),
    )

    queue_mod._run_osint_stage(
        result,
        {"osint_enabled": True, "egress_policy": "intel-only", "osint_top_n": 0},
        "missing-job",
        None,
    )

    assert enriched == public_ips


@pytest.mark.skipif(not FIXTURE_PCAP.exists(), reason="tiny.pcap fixture missing")
def test_api_submission_keeps_zero_osint_limit_through_worker_stage(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.api.app import create_app
    from app.api.deps import get_queue, get_repo, get_settings
    from app.pipeline.runner import PipelineResult

    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "jobs.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    for getter in (get_queue, get_repo, get_settings):
        getter.cache_clear()
    captured = []

    class Queue:
        def enqueue(self, submission):
            captured.append(submission)
            return "j_0123456789abcdef"

    class Config:
        def load_saved(self):
            return {"cfg_osint_top_ips": 0}

    monkeypatch.setattr("app.api.routers.pcaps.get_queue", lambda: Queue())
    monkeypatch.setattr("app.api.routers.pcaps.get_config_manager", lambda: Config())
    try:
        with FIXTURE_PCAP.open("rb") as source:
            response = TestClient(create_app()).post(
                "/api/v1/pcaps",
                headers={"Authorization": "Bearer MAIN"},
                files={"pcap": ("tiny.pcap", source, "application/vnd.tcpdump.pcap")},
                data={"osint_enabled": "true"},
            )
        assert response.status_code == 202, response.text
        assert captured[0].options["osint_top_n"] == 0

        public_ips = [f"8.8.4.{part}" for part in range(1, 62)]
        flows = [
            {
                "src": "10.0.0.1",
                "dst": ip,
                "sport": 50000 + index,
                "dport": 443,
                "proto": "TCP",
                "count": 2,
                "bytes": 128,
                "first_ts": 1_700_000_000,
                "last_ts": 1_700_000_001,
            }
            for index, ip in enumerate(public_ips)
        ]
        result = PipelineResult(
            case_id=response.json()["case_id"],
            features={"flows": flows, "artifacts": {"ips": public_ips, "domains": [], "ja3": []}},
        )
        enriched = []

        def fake_enrich(artifacts, _keys, **_kwargs):
            enriched.extend(artifacts["ips"])
            return {"ips": {ip: {} for ip in artifacts["ips"]}, "domains": {}, "ja3": {}}

        monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"VT_KEY": "inert-test-key"})
        monkeypatch.setattr(queue_mod, "osint_enrich", fake_enrich)
        monkeypatch.setattr(queue_mod, "_update_manual_stage", lambda *_args, **_kwargs: None)
        monkeypatch.setattr(
            queue_mod,
            "_bounded_rdns",
            lambda ips: ({}, {"lookups": 0, "skipped": len(ips), "cache_hits": 0, "timeouts": 0}),
        )
        queue_mod._run_osint_stage(result, captured[0].options, "j_0123456789abcdef", None)

        assert enriched == public_ips
    finally:
        for getter in (get_queue, get_repo, get_settings):
            getter.cache_clear()


@pytest.mark.skipif(not FIXTURE_PCAP.exists(), reason="tiny.pcap fixture missing")
def test_worker_fails_when_evidence_is_not_persisted(tmp_path, monkeypatch):
    """A persistence failure must never be reported as completed evidence."""

    def boom(self, analysis):
        raise RuntimeError("disk full")

    monkeypatch.setattr(CaseRepository, "save_analysis", boom)

    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0005", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0005", pcap_path=str(FIXTURE_PCAP), options_json="{}"))

    _worker_run(job_id, db, str(FIXTURE_PCAP), {"osint_enabled": False})

    job = repo.get_job(job_id)
    assert job.status == JobStatus.FAILED
    assert job.error_code == "evidence_persistence_failed"
    assert job.result_json is None


def test_worker_beacon_records_round_trip(tmp_path, monkeypatch):
    """beacon_df_records must survive persistence into features['beacon_records']."""
    import app.pipeline.runner as runner_mod
    from app.pipeline.runner import PipelineResult

    records = [{"src": "10.0.0.1", "dst": "8.8.8.8", "score": 0.9}]

    def fake_run_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
        return PipelineResult(
            case_id=case_id,
            packet_count=1,
            features={
                "flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "proto": "TCP", "count": 9}],
                "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"], "domains": [], "urls": [], "hashes": [], "ja3": []},
            },
            beacon_df_records=list(records),
            zeek_tables={"conn": [{"uid": "x"}]},
        )

    # _worker_run imports run_pipeline from app.pipeline.runner at call time,
    # so the patch must target the source module, not queue_mod.
    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)

    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0006", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0006", pcap_path=str(fake_pcap), options_json="{}"))

    _worker_run(job_id, db, str(fake_pcap), {"osint_enabled": False})

    result = json.loads(repo.get_job(job_id).result_json)
    assert result["analysis_id"], "persistence must succeed with the faked pipeline result"
    assert result["capture_metrics"]["detectors"]["zeek"] == "available"
    persisted = repo.get_analysis(result["analysis_id"])
    assert persisted.features["beacon_records"] == records
    assert persisted.session_artifacts["beacon_records"] == records
    assert persisted.session_artifacts["zeek_tables"] == {"conn": [{"uid": "x"}]}


@pytest.mark.parametrize("partial_log", [True, False])
def test_expired_deadline_completes_partial_job_without_optional_stages(tmp_path, monkeypatch, partial_log):
    import app.pipeline.runner as runner_mod
    from app.pipeline.progress import JobDeadline
    from app.pipeline.runner import PipelineResult

    ssl_log = tmp_path / "ssl.log"
    if partial_log:
        ssl_log.write_text('{"id.orig_h":"10.0.0.1","ja3":"51c64c77e60f3980eea90869b68c58a8"}\n{broken json\n')

    def fake_run_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
        assert isinstance(options.deadline, JobDeadline)
        return PipelineResult(
            case_id=case_id,
            features={"flows": [], "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": []}},
            zeek_log_paths={"ssl.log": str(ssl_log)},
            carved_items=[{"path": "must-not-scan.bin", "sha256": "ab" * 32}],
        )

    def unexpected(*args, **kwargs):
        raise AssertionError("optional stage ran after deadline")

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    monkeypatch.setattr(queue_mod, "_run_osint_stage", unexpected)
    monkeypatch.setattr(queue_mod, "_run_llm_stage", unexpected)
    monkeypatch.setattr("app.pipeline.yara_scan.scan_carved_files", unexpected)
    monkeypatch.setattr(queue_mod.C, "JOB_DEADLINE_SECONDS", 0)

    pcap = tmp_path / "fake.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0050", title="deadline", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0050", pcap_path=str(pcap), options_json="{}"))

    _worker_run(job_id, db, str(pcap), {"egress_policy": "intel-only", "osint_enabled": True, "llm_enabled": True})

    job = repo.get_job(job_id)
    assert job.status == JobStatus.DONE
    result = json.loads(job.result_json)
    assert result["warnings"] == ["job_deadline", "ja3_unavailable", "zeek_log_scrub_failed"]
    assert result["analysis_id"]
    egress = result["capture_metrics"]["egress"]
    assert egress["policy"] == "intel-only"
    assert egress["osint_requests"] == {}
    assert egress["rdns"]["lookups"] == 0
    assert egress["llm"]["attempted"] is False
    persisted = repo.get_analysis(result["analysis_id"])
    assert persisted.session_artifacts["evidence_provenance"]["egress"] == egress
    stages = result["capture_metrics"]["perf"]["stages"]
    assert persisted.capture_metrics["perf"]["stages"] == stages
    for stage in ("yara_scan", "osint", "llm"):
        assert stages[stage]["partial"] is True
    assert persisted.session_artifacts["ja3_coverage"] == "unavailable"
    assert len(persisted.session_artifacts["ja3_records"]) == int(partial_log)
    assert "ja3_unavailable" in persisted.session_artifacts["pipeline_warnings"]


def test_osint_expiring_mid_stage_keeps_partial_data_and_skips_rdns(monkeypatch, deadline_clock):
    from app.pipeline.progress import JobDeadline
    from app.pipeline.runner import PipelineResult

    result = PipelineResult(
        case_id="case0001",
        features={"flows": [], "artifacts": {"ips": ["8.8.8.8"], "domains": []}},
        deadline=JobDeadline.after(10),
    )
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"GREYNOISE_KEY": "key"})
    monkeypatch.setattr(queue_mod, "_update_manual_stage", lambda *args, **kwargs: None)

    def fake_enrich(artifacts, keys, **kwargs):
        assert kwargs["deadline"] is result.deadline
        assert result.deadline.remaining_seconds() == 10
        deadline_clock.now = result.deadline.expires_at
        return {"ips": {"8.8.8.8": {"greynoise": {"reputation": "known"}}}, "domains": {}, "ja3": {}}

    def unexpected_rdns(*args, **kwargs):
        raise AssertionError("rDNS ran after the job budget expired")

    monkeypatch.setattr(queue_mod, "osint_enrich", fake_enrich)
    monkeypatch.setattr(queue_mod, "_bounded_rdns", unexpected_rdns)
    osint_data = queue_mod._run_osint_stage(result, {"osint_enabled": True}, "j_deadline", repo=None)

    assert osint_data["ips"]["8.8.8.8"]["greynoise"]["reputation"] == "known"
    assert "job_deadline" in result.warnings


def test_worker_llm_opt_in_persists_report(tmp_path, monkeypatch):
    """Streamlit background jobs keep the LLM result outside Session State."""
    import app.llm.providers as provider_mod
    import app.pipeline.runner as runner_mod
    from app.detectors import profiles
    from app.pipeline.perf import PerfCollector
    from app.pipeline.runner import PipelineResult

    collector = PerfCollector()
    with collector.stage("pyshark_pass", bytes_read=24):
        pass
    perf = collector.to_block()
    monkeypatch.setattr("app.detectors.registry._MAX_GROUPED_FINDINGS", 0)
    default = profiles.load_detection_profile()
    monkeypatch.setattr(profiles, "_ROOT", tmp_path)
    (tmp_path / "default.yaml").write_text(default.path.read_text())
    (tmp_path / "triage.yaml").write_text(
        default.path.read_text()
        .replace("name: default", "name: triage")
        .replace("c2_ports: [4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337]", "c2_ports: [9443]")
        .replace("flow_asymmetry_min_bytes: 1000000", "flow_asymmetry_min_bytes: 800000")
    )
    client = "72a589da586844d7f0818ce684948eea"
    server = "b742b407517bac9536a77a7b0fee28e9"
    ssl_log = tmp_path / "ssl.log"
    ssl_log.write_text(
        json.dumps(
            {
                "uid": "Ctestssljob",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "93.184.216.34",
                "id.orig_p": 1234,
                "id.resp_p": 443,
                "ja3": client,
                "ja3s": server,
            }
        )
        + "\n"
    )

    def fake_run_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
        assert options.detection_profile == "triage"
        return PipelineResult(
            case_id=case_id,
            packet_count=2000,
            zeek_log_paths={"ssl.log": str(ssl_log)},
            capture_metrics={"perf": perf},
            features={
                "flows": [
                    {
                        "src": "10.0.0.5",
                        "dst": "93.184.216.34",
                        "sport": 1234,
                        "dport": port,
                        "proto": "tcp",
                        "count": 1000,
                        "bytes": 450_000,
                    }
                    for port in (4444, 9443)
                ],
                "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": []},
            },
        )

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("lmstudio", "http://localhost:1234/v1", "", "test-model", "US English", 32_000, False, "api_key"),
    )
    captured_llm_context = {}

    def fake_synthesize_cited_report(*args, **kwargs):
        assert kwargs["deadline_monotonic"] > time.monotonic()
        captured_llm_context.update(kwargs["context"])
        return _fake_cited_report("# Durable report", kwargs)

    monkeypatch.setattr(provider_mod, "synthesize_cited_report", fake_synthesize_cited_report)

    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0007", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    options = {"osint_enabled": False, "llm_enabled": True, "do_yara": False, "detection_profile": "triage"}
    job_id = repo.create_job(Job(case_id="cafe0007", pcap_path=str(fake_pcap), options_json=json.dumps(options)))

    _worker_run(job_id, db, str(fake_pcap), options)

    result = json.loads(repo.get_job(job_id).result_json)
    persisted = repo.get_analysis(result["analysis_id"])
    assert result["summary_narrative"] == "# Durable report"
    assert persisted.report == "# Durable report"
    assert result["capture_metrics"]["findings_omitted"] == persisted.capture_metrics["findings_omitted"] == {"ja3": 1}
    assert "findings_truncated" in result["warnings"]
    assert "findings_truncated" in captured_llm_context["pipeline_warnings"]
    stages = persisted.capture_metrics["perf"]["stages"]
    assert result["capture_metrics"]["perf"]["stages"] == stages
    assert stages["pyshark_pass"] == perf["stages"]["pyshark_pass"]
    assert stages["llm"]["partial"] is False
    assert persisted.capture_metrics["egress"]["llm"] == {
        "provider": "lmstudio",
        "endpoint_class": "local",
        "attempted": True,
        "blocked": False,
    }
    assert "llm" in persisted.session_artifacts["report_stages"]
    assert "correlations" in captured_llm_context
    (asymmetry,) = captured_llm_context["flow_asymmetry"]
    assert asymmetry.is_suspicious and asymmetry.outbound_bytes == 900_000
    (pair,) = [finding for finding in persisted.findings if finding.detector == "flow_exfil"]
    assert pair.entities["ips"] == [asymmetry.src, asymmetry.dst]
    assert [item.port for item in captured_llm_context["port_anomalies"]] == [9443]
    assert persisted.session_artifacts["detection_profile"] == "triage"
    assert persisted.detection_profile_hash == profiles.load_detection_profile("triage").sha256
    assert captured_llm_context["ja3_analysis"] == persisted.session_artifacts["ja3_analysis"]
    assert captured_llm_context["features"]["artifacts"]["ja3"] == [client]
    assert captured_llm_context["features"]["artifacts"]["ja3s_by_client"] == {client: [server]}
    assert "T1071.001" in result["mitre_techniques"]
    assert result["attack_mapping"] == captured_llm_context["attack_mapping"] == persisted.attack_mapping
    assert captured_llm_context["capture_metrics"]["detectors"]["correlation"] == "available"
    assert "pipeline_warnings" in captured_llm_context


def test_worker_cites_saved_snapshot_before_model_call(tmp_path, monkeypatch):
    """The model sees record IDs from the immutable snapshot it will cite."""
    import app.llm.providers as provider_mod
    import app.pipeline.runner as runner_mod
    from app.contracts.llm import Citation, CitedReport, ResolvedClaim
    from app.pipeline.runner import PipelineResult

    def fake_run_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
        return PipelineResult(
            case_id=case_id,
            packet_count=2,
            features={"flows": [], "artifacts": {"ips": ["198.51.100.7"], "domains": []}},
        )

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("lmstudio", "http://localhost:1234/v1", "", "test-model", "US English", 32_000, False, "api_key"),
    )

    def fake_cited_report(*args, **kwargs):
        record = next(row for row in kwargs["evidence_records"] if row.get("value") == "198.51.100.7")
        assert record["snapshot_id"] == kwargs["snapshot_id"]
        assert repo.get_analysis(record["analysis_id"]) is not None
        return CitedReport(
            outcome="resolved",
            summary="Observed indicator in the capture.",
            claims=[
                ResolvedClaim(
                    statement="The indicator was observed.",
                    severity="medium",
                    confidence="high",
                    evidence_ids=[record["id"]],
                    techniques=[],
                    evidence=[
                        Citation(
                            id=record["id"], type="ip", value=record["value"], investigate_url=record["investigate_url"]
                        )
                    ],
                )
            ],
            snapshot_id=kwargs["snapshot_id"],
            prompted_evidence_count=len(kwargs["evidence_records"]),
        )

    monkeypatch.setattr(provider_mod, "synthesize_cited_report", fake_cited_report)
    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    case_id = repo.create_case(Case(title="cited", status=CaseStatus.IN_PROGRESS))
    opts = {"osint_enabled": False, "llm_enabled": True, "do_yara": False}
    job_id = repo.create_job(Job(case_id=case_id, pcap_path=str(fake_pcap), options_json=json.dumps(opts)))

    _worker_run(job_id, db, str(fake_pcap), opts)

    result = json.loads(repo.get_job(job_id).result_json)
    saved = repo.get_analysis(result["analysis_id"])
    assert saved.session_artifacts["llm_report"]["outcome"] == "resolved"
    assert saved.session_artifacts["llm_report"]["claims"][0]["evidence_ids"]


@pytest.mark.parametrize("expires_during_progress", [False, True])
def test_report_only_job_updates_existing_analysis(tmp_path, monkeypatch, deadline_clock, expires_during_progress):
    import app.llm.providers as provider_mod

    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("lmstudio", "http://localhost:1234/v1", "", "test-model", "US English", 32_000, False, "api_key"),
    )
    monkeypatch.setattr(
        provider_mod, "synthesize_cited_report", lambda *args, **kwargs: _fake_cited_report("# Updated report", kwargs)
    )

    monkeypatch.setattr(queue_mod.C, "JOB_DEADLINE_SECONDS", 1.0)
    update = queue_mod._update_manual_stage

    def final_progress(repo, job_id, stage, **kwargs):
        if expires_during_progress and stage == "LLM report" and kwargs.get("completed"):
            deadline_clock.now = 101.0
        return update(repo, job_id, stage, **kwargs)

    monkeypatch.setattr(queue_mod, "_update_manual_stage", final_progress)

    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    case_id = repo.create_case(Case(title="report-only", status=CaseStatus.IN_PROGRESS))
    analysis = Analysis(
        case_id=case_id,
        pcap_path=str(fake_pcap),
        features={"flows": [], "artifacts": {"ips": []}},
        report="# Old report",
        session_artifacts={"pipeline_stages": ["pyshark_pass"]},
        capture_metrics={"perf": {"pyshark_pass": {"wall_seconds": 0.25}}},
    )
    analysis_id = repo.save_analysis(analysis)
    options = {
        "_job_type": "llm_report",
        "_analysis_id": analysis_id,
        "llm_enabled": True,
    }
    job_id = repo.create_job(
        Job(case_id=case_id, pcap_path=str(fake_pcap), options_json=json.dumps(options), kind=JobKind.LLM_REPORT)
    )

    _worker_run(job_id, db, str(fake_pcap), options)

    result = json.loads(repo.get_job(job_id).result_json)
    persisted = repo.get_analysis(analysis_id)
    assert result["analysis_id"] == analysis_id
    assert persisted.report == "# Updated report"
    stages = persisted.capture_metrics["perf"]["stages"]
    assert result["capture_metrics"]["perf"]["stages"] == stages
    assert stages["pyshark_pass"]["wall_seconds"] == 0.25
    assert stages["llm"]["partial"] is False
    assert persisted.features == {"flows": [], "artifacts": {"ips": []}}
    assert repo.get_case(case_id).analysis_count == 1


@pytest.mark.parametrize("coverage", ["complete", "unavailable"])
def test_report_regeneration_uses_saved_ja3_after_zeek_pruning(tmp_path, monkeypatch, coverage):
    import app.llm.providers as provider_mod
    from app.pipeline.runner import PipelineResult

    db = str(tmp_path / "cases.db")
    repo = CaseRepository(db_path=db)
    case_id = repo.create_case(Case(title="pruned zeek"))
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    run_dir = tmp_path / "zeek_run"
    run_dir.mkdir()
    ssl_log = run_dir / "ssl.log"
    ssl_log.write_text(
        json.dumps(
            {
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "8.8.8.8",
                "id.orig_p": 54321,
                "id.resp_p": 443,
                "ja3": "51c64c77e60f3980eea90869b68c58a8",
                "ja3s": "efgh5678efgh5678efgh5678efgh5678",
                "server_name": "example.com",
            }
        )
        + "\n"
    )
    if coverage == "unavailable":
        with ssl_log.open("a", encoding="utf-8") as output:
            output.write("{broken json\n")
    result = PipelineResult(
        case_id=case_id,
        packet_count=1,
        features={"flows": [], "artifacts": {"ips": ["8.8.8.8"], "domains": []}},
        zeek_log_paths={"ssl.log": str(ssl_log)},
        stages_run=["zeek"],
    )
    job = Job(case_id=case_id, pcap_path=str(pcap), options_json="{}", kind=JobKind.ANALYSIS)
    repo.create_job(job)
    monkeypatch.setattr("app.agents.provenance.capture_provenance", lambda *args: {"schema_version": "1"})
    queue_mod._persist_analysis(result, job, str(pcap), {}, None, repo)
    original = repo.get_analysis(result.analysis_id)
    assert original.session_artifacts["ja3_coverage"] == coverage
    assert original.session_artifacts["ja3_records"][0]["server_name"] == "example.com"
    summary = original.session_artifacts["ja3_analysis"]

    shutil.rmtree(run_dir)
    context = {}
    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("lmstudio", "http://localhost:1234/v1", "", "model", "en", 32000, False, "api_key"),
    )

    def synthesize(_provider, **kwargs):
        context.update(kwargs["context"])
        return _fake_cited_report("# Refreshed", kwargs)

    monkeypatch.setattr(provider_mod, "synthesize_cited_report", synthesize)
    options = {"_job_type": "llm_report", "_analysis_id": original.id, "llm_enabled": True}
    report_job = Job(case_id=case_id, pcap_path=str(pcap), options_json=json.dumps(options), kind=JobKind.LLM_REPORT)
    repo.create_job(report_job)
    queue_mod._worker_run(report_job.id, db, str(pcap), options)

    refreshed = repo.get_analysis(original.id)
    assert repo.get_job(report_job.id).status == JobStatus.DONE
    assert context["ja3_analysis"] == summary
    assert context["ja3_coverage"] == coverage
    assert refreshed.session_artifacts["ja3_records"] == original.session_artifacts["ja3_records"]
    assert refreshed.report == "# Refreshed"
    assert ("ja3_unavailable" in context["pipeline_warnings"]) is (coverage == "unavailable")


def test_report_only_job_skips_llm_after_deadline(tmp_path, monkeypatch):
    monkeypatch.setattr(queue_mod.C, "JOB_DEADLINE_SECONDS", 0)

    def unexpected(*args, **kwargs):
        raise AssertionError("expired report job must not invoke the LLM")

    monkeypatch.setattr(queue_mod, "_run_llm_stage", unexpected)
    pcap = tmp_path / "fake.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    case_id = repo.create_case(Case(title="report-only", status=CaseStatus.IN_PROGRESS))
    analysis_id = repo.save_analysis(Analysis(case_id=case_id, pcap_path=str(pcap), report="# Old report"))
    options = {"_job_type": "llm_report", "_analysis_id": analysis_id, "llm_enabled": True, "egress_policy": "offline"}
    job_id = repo.create_job(
        Job(case_id=case_id, pcap_path=str(pcap), options_json=json.dumps(options), kind=JobKind.LLM_REPORT)
    )

    _worker_run(job_id, db, str(pcap), options)

    job = repo.get_job(job_id)
    assert job.status == JobStatus.DONE
    assert "job_deadline" in json.loads(job.result_json)["warnings"]
    saved = repo.get_analysis(analysis_id)
    assert saved.report == "# Old report"
    assert saved.capture_metrics["report_egress"]["policy"] == "offline"
    assert saved.capture_metrics["report_egress"]["llm"]["attempted"] is False


def test_report_only_deadline_during_llm_keeps_saved_report_and_stage_state(tmp_path, monkeypatch, deadline_clock):
    import app.llm.providers as provider_mod

    monkeypatch.setattr(queue_mod.C, "JOB_DEADLINE_SECONDS", 1.0)
    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("anthropic", "", "test-key", "test-model", "US English", 32_000, False, "api_key"),
    )
    called = []

    def expires_during_call(*args, **kwargs):
        called.append(True)
        assert kwargs["deadline_monotonic"] - deadline_clock.now == 1
        deadline_clock.now = kwargs["deadline_monotonic"]
        return _fake_cited_report("_Anthropic report generation failed: Job deadline reached_", kwargs)

    monkeypatch.setattr(provider_mod, "synthesize_cited_report", expires_during_call)
    pcap = tmp_path / "fake.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    case_id = repo.create_case(Case(title="report-only", status=CaseStatus.IN_PROGRESS))
    analysis_id = repo.save_analysis(
        Analysis(
            case_id=case_id,
            pcap_path=str(pcap),
            report="# Good old report",
            session_artifacts={"pipeline_stages": ["pyshark_pass"]},
        )
    )
    options = {"_job_type": "llm_report", "_analysis_id": analysis_id, "llm_enabled": True, "egress_policy": "full"}
    job_id = repo.create_job(
        Job(case_id=case_id, pcap_path=str(pcap), options_json=json.dumps(options), kind=JobKind.LLM_REPORT)
    )

    _worker_run(job_id, db, str(pcap), options)

    assert called
    job = repo.get_job(job_id)
    result = json.loads(job.result_json)
    persisted = repo.get_analysis(analysis_id)
    assert job.status == JobStatus.DONE
    assert "job_deadline" in result["warnings"]
    assert "llm" not in result["stages_run"]
    assert persisted.report == "# Good old report"
    assert "llm" not in persisted.session_artifacts["pipeline_stages"]
    stage = result["capture_metrics"]["perf"]["stages"]["llm"]
    assert stage["partial"] is True
    assert persisted.capture_metrics["perf"]["stages"]["llm"] == stage


def test_report_retry_is_judged_by_its_own_llm_attempt_not_the_saved_report(tmp_path, monkeypatch):
    import app.llm.providers as provider_mod
    from app.web.state import serialize_jobs

    pcap = tmp_path / "fake.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    case_id = repo.create_case(Case(title="report retry", status=CaseStatus.IN_PROGRESS))
    # The analysis already has a successful report, and its stage list says so.
    coverage = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve", "yara_scan"]
    analysis_id = repo.save_analysis(
        Analysis(
            case_id=case_id,
            pcap_path=str(pcap),
            report="# Good old report",
            session_artifacts={"pipeline_stages": [*coverage, "osint", "llm"], "pipeline_warnings": ["llm_failed"]},
        )
    )
    options = {"_job_type": "llm_report", "_analysis_id": analysis_id, "llm_enabled": True, "egress_policy": "full"}

    def retry():
        job_id = repo.create_job(
            Job(case_id=case_id, pcap_path=str(pcap), options_json=json.dumps(options), kind=JobKind.LLM_REPORT)
        )
        _worker_run(job_id, db, str(pcap), options)
        assert repo.get_job(job_id).status == JobStatus.DONE
        return job_id, json.loads(repo.get_job(job_id).result_json)

    # A configured cloud model whose API key is missing: this retry never attempts generation.
    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("anthropic", "", "", "test-model", "US English", 32_000, False, "api_key"),
    )
    unconfigured, receipt = retry()
    assert receipt["capture_metrics"]["egress"]["llm"]["attempted"] is False
    assert "llm_not_configured" in receipt["warnings"]
    assert "llm" not in receipt["stages_run"]
    # The saved report and the analysis's own coverage are untouched.
    assert repo.get_analysis(analysis_id).report == "# Good old report"
    assert repo.get_analysis(analysis_id).session_artifacts["pipeline_stages"] == [*coverage, "osint", "llm"]

    # A retry that does generate the report.
    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("lmstudio", "http://localhost:1234/v1", "", "model", "en", 32000, False, "api_key"),
    )
    monkeypatch.setattr(
        provider_mod, "synthesize_cited_report", lambda _provider, **kwargs: _fake_cited_report("# New", kwargs)
    )
    generated, receipt = retry()
    assert "llm" in receipt["stages_run"]
    # An earlier LLM failure in the analysis is not this retry's outcome.
    assert "llm_failed" not in receipt["warnings"]

    jobs = {job["id"]: job for job in serialize_jobs(repo)}
    assert jobs[unconfigured]["stages"] == [*coverage, "osint"]
    assert jobs[unconfigured]["skip_reasons"] == {"llm": "not_configured"}
    assert jobs[generated]["stages"] == [*coverage, "osint", "llm"]
    assert jobs[generated]["skip_reasons"] == {}


# ---------------------------------------------------------------------------
# Task 3: progress reconciliation on completion
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not FIXTURE_PCAP.exists(), reason="tiny.pcap fixture missing")
def test_done_job_reports_complete_progress(tmp_path):
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0005", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0005", pcap_path=str(FIXTURE_PCAP), options_json="{}"))

    _worker_run(job_id, db, str(FIXTURE_PCAP), {"osint_enabled": False})

    job = repo.get_job(job_id)
    assert job.status.value == "done"
    assert job.progress_done == job.progress_total
    assert job.progress_stage == "Complete"


# ---------------------------------------------------------------------------
# Carry-over A: YARA stage coverage
# ---------------------------------------------------------------------------


def test_worker_runs_yara_when_carved_items_exist(tmp_path, monkeypatch):
    """Worker must call scan_carved_files and persist yara_results when carved_items is non-empty."""
    import app.pipeline.runner as runner_mod
    from app.pipeline.runner import PipelineResult

    carved = [{"path": "x.bin", "sha256": "ab" * 32}]
    yara_call_args = {}

    def fake_run_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
        return PipelineResult(
            case_id=case_id,
            packet_count=1,
            features={
                "flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "proto": "TCP", "count": 9}],
                "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"], "domains": [], "urls": [], "hashes": [], "ja3": []},
            },
            carved_items=list(carved),
        )

    def fake_scan(items, rules_dirs=None, **kwargs):
        yara_call_args["items"] = items
        return {"matches": [], "scanned": 1}

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    monkeypatch.setattr("app.pipeline.yara_scan.scan_carved_files", fake_scan)

    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0010", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0010", pcap_path=str(fake_pcap), options_json="{}"))

    _worker_run(job_id, db, str(fake_pcap), {"osint_enabled": False, "do_yara": True})

    result = json.loads(repo.get_job(job_id).result_json)
    assert "yara_scan" in result["stages_run"], "yara_scan must be recorded in stages_run"
    assert yara_call_args.get("items") == carved, "scan_carved_files must receive the carved_items list"
    analysis = repo.get_analysis(result["analysis_id"])
    assert analysis.yara_results == {"matches": [], "scanned": 1}
    stage = analysis.capture_metrics["perf"]["stages"]["yara_scan"]
    assert stage["partial"] is False
    assert result["capture_metrics"]["perf"]["stages"]["yara_scan"] == stage


def test_completed_yara_scan_is_not_partial_when_final_progress_crosses_deadline(tmp_path, monkeypatch, deadline_clock):
    pytest.importorskip("yara")

    from app.pipeline import runner, yara_scan

    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    carved = tmp_path / "payload.bin"
    payload = b"timing fixture"
    carved.write_bytes(payload)
    carved_item = {
        "path": str(carved),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "src_ip": "192.0.2.1",
        "dst_ip": "192.0.2.2",
    }
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "timing.yar").write_text('rule sample { strings: $s = "timing fixture" condition: $s }')

    monkeypatch.setattr(
        runner,
        "run_pipeline",
        lambda **kwargs: runner.PipelineResult(case_id=kwargs["case_id"], carved_items=[carved_item]),
    )
    scan = yara_scan.scan_carved_files
    monkeypatch.setattr(yara_scan, "time", SimpleNamespace(monotonic=lambda: deadline_clock.now, time=time.time))
    monkeypatch.setattr(
        yara_scan, "scan_carved_files", lambda items, **kw: scan(items, [str(rules)], deadline=kw["deadline"])
    )
    monkeypatch.setattr(queue_mod.C, "JOB_DEADLINE_SECONDS", 1.0)
    update = queue_mod._update_manual_stage

    def expire_during_final_progress(repo, job_id, stage, **kwargs):
        if stage == "YARA Scanning" and kwargs.get("completed"):
            deadline_clock.now = 101.0
        return update(repo, job_id, stage, **kwargs)

    monkeypatch.setattr(queue_mod, "_update_manual_stage", expire_during_final_progress)
    db = str(tmp_path / "cases.db")
    repo = CaseRepository(db_path=db)
    case_id = repo.create_case(Case(title="timing"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path=str(pcap), options_json="{}"))

    _worker_run(job_id, db, str(pcap), {"osint_enabled": False})

    job = repo.get_job(job_id)
    assert job.status == JobStatus.DONE
    result = json.loads(job.result_json)
    analysis = repo.get_analysis(result["analysis_id"])
    assert analysis.yara_results["scanned"] == analysis.yara_results["matched"] == 1
    assert analysis.yara_results["errors"] == 0
    assert analysis.yara_results["warnings"] == []
    stage = analysis.capture_metrics["perf"]["stages"]["yara_scan"]
    assert stage["partial"] is False
    assert result["capture_metrics"]["perf"]["stages"]["yara_scan"] == stage


def test_worker_records_yara_stage_when_no_carved_items(tmp_path, monkeypatch):
    import app.pipeline.runner as runner_mod

    monkeypatch.setattr(runner_mod, "run_pipeline", _instrumented_pipeline({}))
    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0012", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0012", pcap_path=str(fake_pcap), options_json="{}"))

    _worker_run(job_id, db, str(fake_pcap), {"osint_enabled": False, "do_yara": True})

    result = json.loads(repo.get_job(job_id).result_json)
    assert "yara_scan_skipped" in result["stages_run"]


def test_worker_yara_failure_degrades_to_warning(tmp_path, monkeypatch):
    """A crash in scan_carved_files must not fail the job — warn + yara_results stays None."""
    import app.pipeline.runner as runner_mod
    from app.pipeline.runner import PipelineResult

    carved = [{"path": "x.bin", "sha256": "ab" * 32}]

    def fake_run_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
        return PipelineResult(
            case_id=case_id,
            packet_count=1,
            features={
                "flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "proto": "TCP", "count": 9}],
                "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"], "domains": [], "urls": [], "hashes": [], "ja3": []},
            },
            carved_items=list(carved),
        )

    def fake_scan_boom(items, rules_dirs=None, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    monkeypatch.setattr("app.pipeline.yara_scan.scan_carved_files", fake_scan_boom)

    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0011", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0011", pcap_path=str(fake_pcap), options_json="{}"))

    _worker_run(job_id, db, str(fake_pcap), {"osint_enabled": False, "do_yara": True})

    job = repo.get_job(job_id)
    assert job.status.value == "done", "job must remain done despite YARA failure"
    result = json.loads(job.result_json)
    assert WARNING_YARA_FAILED in result["warnings"]
    analysis = repo.get_analysis(result["analysis_id"])
    assert analysis.yara_results is None


# ---------------------------------------------------------------------------
# Task 5b: worker cancel guard
# ---------------------------------------------------------------------------


def _instrumented_pipeline(calls: dict):
    """Build a run_pipeline stand-in that records invocation (production-shape result)."""
    from app.pipeline.runner import PipelineResult

    def fake_run_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
        calls["ran"] = True
        return PipelineResult(
            case_id=case_id,
            packet_count=1,
            features={
                "flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "proto": "TCP", "count": 9}],
                "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"], "domains": [], "urls": [], "hashes": [], "ja3": []},
            },
        )

    return fake_run_pipeline


def test_worker_skips_cancelled_job(tmp_path, monkeypatch):
    """A job cancelled between enqueue and execution must not run the pipeline."""
    import app.pipeline.runner as runner_mod

    calls: dict = {}
    monkeypatch.setattr(runner_mod, "run_pipeline", _instrumented_pipeline(calls))

    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0020", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0020", pcap_path=str(fake_pcap), options_json="{}"))
    assert cancel_queued_job(repo, job_id) is True

    _worker_run(job_id, db, str(fake_pcap), {"osint_enabled": False})

    job = repo.get_job(job_id)
    assert job.status == JobStatus.CANCELLED, f"cancelled job must stay cancelled, got {job.status.value}"
    assert "ran" not in calls, "pipeline must not run for a cancelled job"
    assert repo.get_case("cafe0020").analyses == [], "no analysis may be persisted for a cancelled job"


def test_worker_skips_deleted_job(tmp_path, monkeypatch):
    """delete_case explicitly deletes the job row (FK pragma is off, so nothing
    cascades) — the already-submitted future must no-op."""
    import app.pipeline.runner as runner_mod

    calls: dict = {}
    monkeypatch.setattr(runner_mod, "run_pipeline", _instrumented_pipeline(calls))

    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0021", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    job_id = repo.create_job(Job(case_id="cafe0021", pcap_path=str(fake_pcap), options_json="{}"))
    assert repo.delete_case("cafe0021") is True

    _worker_run(job_id, db, str(fake_pcap), {"osint_enabled": False})

    assert repo.get_job(job_id) is None, "the explicitly-deleted job row must stay gone"
    assert "ran" not in calls, "pipeline must not run for a deleted job"
    conn = repo._get_conn()
    try:
        orphans = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        assert orphans == 0, "no orphan analysis may be created for a deleted case"
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Task 8b: CAS status transitions + atomic finalize
# ---------------------------------------------------------------------------


def test_start_job_if_queued_flips_exactly_once(tmp_path):
    """The CAS RUNNING flip succeeds once on a queued job and loses thereafter."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))

    assert repo.start_job_if_queued(job_id) is True
    j = repo.get_job(job_id)
    assert j.status == JobStatus.RUNNING
    assert j.started_at is not None
    assert j.heartbeat_at is not None

    # A second contender loses: the job is no longer queued.
    assert repo.start_job_if_queued(job_id) is False
    assert repo.get_job(job_id).status == JobStatus.RUNNING


def test_start_job_if_queued_false_on_cancelled(tmp_path):
    """A job cancelled before the flip must stay cancelled — the flip loses."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    assert repo.cancel_job_if_queued(job_id) is True

    assert repo.start_job_if_queued(job_id) is False
    assert repo.get_job(job_id).status == JobStatus.CANCELLED


def test_start_job_if_queued_false_on_missing(tmp_path):
    """A deleted/never-created job id must not be resurrected by the flip."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    assert repo.start_job_if_queued("j_missing0") is False


def test_cancel_job_if_queued_false_on_running(tmp_path):
    """Cancel-if-queued must lose against a job that already started."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    assert repo.start_job_if_queued(job_id) is True

    assert repo.cancel_job_if_queued(job_id) is False
    assert repo.get_job(job_id).status == JobStatus.RUNNING


def test_cancel_job_if_queued_false_on_missing(tmp_path):
    """cancel_queued_job must return False (not raise) for a nonexistent job id."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    ok = cancel_queued_job(repo, "j_nonexistent_99")
    assert ok is False


def test_complete_job_noop_on_deleted_row(tmp_path):
    """complete_job on a nonexistent job id must not raise; the jobs table stays empty."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    # Must not raise even when the row is gone.
    repo.complete_job("j_ghost_00", b'{"ok": true}')
    conn = repo._get_conn()
    try:
        count = conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
    finally:
        conn.close()
    assert count == 0


def test_complete_job_sets_done_and_reconciles_progress(tmp_path):
    """complete_job must finalize status, result, and progress in one write."""
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="T"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    assert repo.start_job_if_queued(job_id) is True
    repo.update_job_progress(job_id, "Parsing", 5, 10)

    repo.complete_job(job_id, b'{"ok": true}')

    j = repo.get_job(job_id)
    assert j.status == JobStatus.DONE
    assert j.finished_at is not None
    assert json.loads(j.result_json) == {"ok": True}
    assert j.progress_stage == "Complete"
    assert j.progress_done == j.progress_total == 10


def _run_llm_worker(tmp_path, monkeypatch, settings, *, options=None, saved_config=None):
    """Run a worker job with the LLM stage enabled; return (warnings, synthesize kwargs, calls)."""
    import app.llm.providers as provider_mod
    import app.pipeline.runner as runner_mod
    from app.pipeline.runner import PipelineResult

    def fake_run_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
        return PipelineResult(
            case_id=case_id,
            packet_count=1,
            features={"flows": [], "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": []}},
        )

    calls: list[dict] = []

    def fake_synthesize_cited_report(*args, **kwargs):
        calls.append({"args": args, **kwargs})
        return _fake_cited_report("# Subscription report", kwargs)

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    if settings is None:
        monkeypatch.setattr(queue_mod, "_load_llm_settings", lambda: pytest.fail("live LLM settings were reloaded"))

        class Config:
            def load_saved(self):
                return saved_config or {}

        monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: Config())
        monkeypatch.setattr("app.agents.provenance.get_config_manager", lambda: Config())
    else:
        monkeypatch.setattr(queue_mod, "_load_llm_settings", lambda: settings)
    monkeypatch.setattr(provider_mod, "synthesize_cited_report", fake_synthesize_cited_report)

    fake_pcap = tmp_path / "fake.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    db = str(tmp_path / "t.db")
    repo = CaseRepository(db_path=db)
    repo.create_case(Case(id="cafe0008", title="t", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    effective_options = options or {
        "egress_policy": "full",
        "osint_enabled": False,
        "llm_enabled": True,
        "do_yara": False,
    }
    job_id = repo.create_job(
        Job(case_id="cafe0008", pcap_path=str(fake_pcap), options_json=json.dumps(effective_options))
    )

    _worker_run(
        job_id,
        db,
        str(fake_pcap),
        effective_options,
    )

    result = json.loads(repo.get_job(job_id).result_json)
    return result, calls


def test_subscription_mode_runs_without_api_key_or_model(tmp_path, monkeypatch):
    settings = ("anthropic", "", "", "", "US English", 32_000, False, "subscription")

    result, calls = _run_llm_worker(tmp_path, monkeypatch, settings)

    assert result["summary_narrative"] == "# Subscription report"
    assert "llm_not_configured" not in result["warnings"]
    (call,) = calls
    assert call["args"] == ("anthropic",)
    assert (call["auth_mode"], call["api_key"], call["model"]) == ("subscription", "", "")


def test_api_key_mode_without_key_still_records_not_configured(tmp_path, monkeypatch):
    settings = ("openai", "", "", "gpt-4o", "US English", 32_000, False, "api_key")

    result, calls = _run_llm_worker(tmp_path, monkeypatch, settings)

    assert calls == []
    assert "llm_not_configured" in result["warnings"]


def _enqueued_llm_options(saved):
    from app.services.settings import RunSettings, effective_option_snapshot

    settings = RunSettings.resolve(
        explicit={"egress_policy": "offline", "osint_enabled": False, "llm_enabled": True},
        saved=saved,
        environ={},
    )
    return effective_option_snapshot(settings) | {"do_yara": False}


def test_worker_uses_enqueued_llm_snapshot_when_live_preferences_change(tmp_path, monkeypatch):
    queued = {
        "cfg_llm_provider": "lmstudio",
        "cfg_llm_endpoint": "http://localhost:1234/v1/team-a",
        "cfg_llm_model": "queued-model",
        "cfg_llm_language": "zh-TW",
        "cfg_llm_context_window": 16000,
        "cfg_llm_unlimited_context": True,
    }
    snapshot = _enqueued_llm_options(queued)
    live = queued | {
        "cfg_llm_provider": "openai",
        "cfg_llm_model": "changed-model",
        "cfg_llm_language": "en",
        "cfg_llm_context_window": 12000,
        "cfg_llm_unlimited_context": False,
    }
    monkeypatch.setenv("LMSTUDIO_API_KEY", "")

    result, calls = _run_llm_worker(tmp_path, monkeypatch, None, options=snapshot, saved_config=live)

    assert result["summary_narrative"] == "# Subscription report"
    (call,) = calls
    assert call["args"] == ("lmstudio",)
    assert call["base_url"] == queued["cfg_llm_endpoint"]
    assert call["model"] == "queued-model"
    assert call["language"] == "zh-TW"
    assert call["context_window_tokens"] == 16000
    assert call["unlimited_context"] is True
    assert result["capture_metrics"]["egress"]["llm"]["attempted"] is True
    saved_analysis = CaseRepository(db_path=str(tmp_path / "t.db")).get_analysis(result["analysis_id"])
    profile = saved_analysis.session_artifacts["evidence_provenance"]["run_profile"]["llm"]
    assert profile["provider"] == "lmstudio"
    assert profile["model"] == "queued-model"
    assert profile["language"] == "zh-TW"
    assert profile["context_window"] == 16000
    assert profile["unlimited_context"] is True
    assert profile["endpoint_identity"] == snapshot["_llm_endpoint_identity"]


def test_worker_blocks_snapshot_if_trusted_endpoint_path_changes(tmp_path, monkeypatch):
    queued = {
        "cfg_llm_provider": "lmstudio",
        "cfg_llm_endpoint": "http://localhost:1234/v1/team-a",
        "cfg_llm_model": "queued-model",
    }
    snapshot = _enqueued_llm_options(queued)
    live = queued | {"cfg_llm_endpoint": "http://localhost:1234/v1/team-b"}
    monkeypatch.setenv("LMSTUDIO_API_KEY", "")

    result, calls = _run_llm_worker(tmp_path, monkeypatch, None, options=snapshot, saved_config=live)

    assert calls == []
    assert "llm_snapshot_mismatch" in result["warnings"]
    assert "llm" not in result["stages_run"]
    assert result["analysis_id"]
    assert result["capture_metrics"]["egress"]["llm"]["attempted"] is False


def test_worker_blocks_blank_saved_url_when_environment_endpoint_path_changes(tmp_path, monkeypatch):
    from app.services.settings import RunSettings, effective_option_snapshot

    saved = {"cfg_llm_provider": "openai", "cfg_openai_base_url": "", "cfg_openai_model": "queued-model"}
    snapshot = effective_option_snapshot(
        RunSettings.resolve(
            explicit={"egress_policy": "full", "osint_enabled": False, "llm_enabled": True},
            saved=saved,
            environ={"OPENAI_BASE_URL": "https://proxy.example/v1/tenant-a-secret"},
        )
    ) | {"do_yara": False}
    assert "tenant-a-secret" not in json.dumps(snapshot)
    monkeypatch.setenv("OPENAI_BASE_URL", "https://proxy.example/v1/tenant-b-secret")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    result, calls = _run_llm_worker(tmp_path, monkeypatch, None, options=snapshot, saved_config=saved)

    assert calls == []
    assert "llm_snapshot_mismatch" in result["warnings"]
    assert result["capture_metrics"]["egress"]["llm"]["attempted"] is False


def test_worker_rechecks_trusted_secret_for_snapshotted_cloud_llm(tmp_path, monkeypatch):
    queued = {
        "cfg_llm_provider": "openai",
        "cfg_openai_base_url": "https://api.openai.com/v1",
        "cfg_openai_model": "queued-model",
        "cfg_openai_cloud_key": "test-api-key-12345",
    }
    from app.services.settings import RunSettings, effective_option_snapshot

    snapshot = effective_option_snapshot(
        RunSettings.resolve(
            explicit={"egress_policy": "full", "osint_enabled": False, "llm_enabled": True},
            saved=queued,
            environ={},
        )
    ) | {"do_yara": False}
    live = queued | {"cfg_openai_cloud_key": ""}
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    result, calls = _run_llm_worker(tmp_path, monkeypatch, None, options=snapshot, saved_config=live)

    assert calls == []
    assert "llm_not_configured" in result["warnings"]
    assert result["capture_metrics"]["egress"]["llm"]["attempted"] is False


def test_worker_rechecks_egress_policy_for_snapshotted_cloud_llm(tmp_path, monkeypatch):
    from app.services.settings import RunSettings, effective_option_snapshot

    saved = {
        "cfg_llm_provider": "openai",
        "cfg_openai_base_url": "https://api.openai.com/v1",
        "cfg_openai_model": "queued-model",
        "cfg_openai_cloud_key": "test-api-key-12345",
    }
    snapshot = effective_option_snapshot(
        RunSettings.resolve(
            explicit={"egress_policy": "full", "osint_enabled": False, "llm_enabled": True},
            saved=saved,
            environ={},
        )
    ) | {"do_yara": False, "egress_policy": "offline"}
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    result, calls = _run_llm_worker(tmp_path, monkeypatch, None, options=snapshot, saved_config=saved)

    assert calls == []
    assert "cloud_llm_blocked_by_egress_policy" in result["warnings"]
    assert result["capture_metrics"]["egress"]["llm"]["blocked"] is True


def test_worker_applies_saved_policy_tightened_after_llm_enqueue(tmp_path, monkeypatch):
    queued = {
        "cfg_egress_policy": "full",
        "cfg_llm_provider": "openai",
        "cfg_openai_base_url": "https://api.openai.com/v1",
        "cfg_openai_model": "queued-model",
        "cfg_openai_cloud_key": "test-api-key-12345",
    }
    from app.services.settings import RunSettings, effective_option_snapshot

    snapshot = effective_option_snapshot(
        RunSettings.resolve(
            explicit={"egress_policy": "full", "osint_enabled": False, "llm_enabled": True},
            saved=queued,
            environ={},
        )
    ) | {"do_yara": False, "_llm_snapshot_required": True}
    live = queued | {"cfg_egress_policy": "offline"}
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    result, calls = _run_llm_worker(tmp_path, monkeypatch, None, options=snapshot, saved_config=live)

    assert calls == []
    assert "cloud_llm_blocked_by_egress_policy" in result["warnings"]
    assert result["capture_metrics"]["egress"]["policy"] == "offline"
    assert result["capture_metrics"]["egress"]["llm"]["attempted"] is False


def test_worker_applies_saved_policy_tightened_after_osint_enqueue(monkeypatch):
    from app.pipeline.runner import PipelineResult

    live = {"cfg_egress_policy": "full"}

    class Config:
        def load_saved(self):
            return dict(live)

    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: Config())
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"VT_KEY": "inert-test-key"})
    monkeypatch.setattr(queue_mod, "osint_enrich", lambda *_a, **_kw: pytest.fail("OSINT ran after policy tightened"))
    monkeypatch.setattr(queue_mod, "_bounded_rdns", lambda *_a: pytest.fail("PTR ran after policy tightened"))
    monkeypatch.setattr(queue_mod, "_update_manual_stage", lambda *_a, **_kw: None)
    queued_options = {"osint_enabled": True, "egress_policy": "full"}
    live["cfg_egress_policy"] = "offline"
    result = PipelineResult(features={"flows": [], "artifacts": {"ips": ["8.8.8.8"], "domains": [], "ja3": []}})

    output = queue_mod._run_osint_stage(result, queued_options, "waiting-job", None)

    assert output == {"ips": {}, "domains": {}, "ja3": {}}
    assert result.capture_metrics["egress"]["policy"] == "offline"
    assert result.capture_metrics["egress"]["rdns"]["skipped"] == 1


def test_trusted_policy_read_does_not_decrypt_unrelated_saved_secrets(tmp_path, monkeypatch):
    from app.utils.config_manager import ConfigManager

    path = tmp_path / "settings.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "_explicit_keys": ["cfg_egress_policy", "cfg_openai_cloud_key"],
                "cfg_egress_policy": "full",
                "cfg_openai_cloud_key": "ENC[unreadable-test-ciphertext]",
            }
        )
    )
    manager = ConfigManager(path)
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)

    assert queue_mod._effective_egress_policy({"egress_policy": "full"}).value == "full"


def test_waiting_job_rechecks_saved_policy_before_any_external_stage(tmp_path, monkeypatch):
    import app.llm.providers as providers_mod
    import app.pipeline.runner as runner_mod
    from app.pipeline.runner import PipelineResult

    class FakeExecutor:
        def __init__(self, **_kwargs):
            self.submitted = []

        def submit(self, *args):
            self.submitted.append(args)

        def shutdown(self, **_kwargs):
            pass

    saved = {
        "cfg_egress_policy": "full",
        "cfg_llm_provider": "openai",
        "cfg_openai_base_url": "https://api.openai.com/v1",
        "cfg_openai_model": "queued-model",
        "cfg_openai_cloud_key": "test-api-key-12345",
    }

    class Config:
        def load_saved(self):
            return dict(saved)

    monkeypatch.setattr(queue_mod, "ProcessPoolExecutor", FakeExecutor)
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: Config())
    monkeypatch.setattr("app.agents.provenance.get_config_manager", lambda: Config())
    monkeypatch.setattr(
        runner_mod,
        "run_pipeline",
        lambda **kwargs: PipelineResult(
            case_id=kwargs["case_id"],
            features={"flows": [], "artifacts": {"ips": ["8.8.8.8"], "domains": [], "ja3": []}},
        ),
    )
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"VT_KEY": "inert-test-key"})
    monkeypatch.setattr(queue_mod, "osint_enrich", lambda *_a, **_kw: pytest.fail("OSINT left a tightened queue"))
    monkeypatch.setattr(queue_mod, "_bounded_rdns", lambda *_a: pytest.fail("PTR left a tightened queue"))
    monkeypatch.setattr(
        providers_mod, "synthesize_report", lambda *_a, **_kw: pytest.fail("LLM left a tightened queue")
    )
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    repo = CaseRepository(db_path=str(tmp_path / "jobs.db"))
    case_id = repo.create_case(Case(title="waiting policy"))
    queue = InProcessJobQueue(repo, max_workers=1)
    try:
        job_id = queue.enqueue(
            JobSubmission(
                case_id=case_id,
                pcap_path=str(capture),
                options={
                    "egress_policy": "full",
                    "osint_enabled": True,
                    "llm_enabled": True,
                    "do_yara": False,
                },
            )
        )
        queued = repo.get_job(job_id)
        options = json.loads(queued.options_json)
        assert queued.status == JobStatus.QUEUED
        assert options["egress_policy"] == "full"
        assert options["_llm_snapshot_required"] is True

        saved["cfg_egress_policy"] = "offline"
        _worker_run(job_id, str(repo._db_path), str(capture), options)

        completed = repo.get_job(job_id)
        assert completed.status == JobStatus.DONE
        result = json.loads(completed.result_json)
        assert result["capture_metrics"]["egress"]["policy"] == "offline"
        assert result["capture_metrics"]["egress"]["rdns"]["lookups"] == 0
        assert "osint" not in result["stages_run"]
        assert "llm" not in result["stages_run"]
    finally:
        queue.shutdown(wait=False)


def test_new_llm_jobs_without_snapshot_fail_closed_but_preupgrade_jobs_warn(tmp_path, monkeypatch):
    (tmp_path / "modern").mkdir()
    (tmp_path / "legacy").mkdir()
    modern, modern_calls = _run_llm_worker(
        tmp_path / "modern",
        monkeypatch,
        None,
        options={"_llm_snapshot_required": True, "egress_policy": "full", "llm_enabled": True, "do_yara": False},
        saved_config={},
    )
    assert modern_calls == []
    assert "llm_snapshot_mismatch" in modern["warnings"]

    legacy, legacy_calls = _run_llm_worker(
        tmp_path / "legacy",
        monkeypatch,
        ("lmstudio", "http://localhost:1234/v1", "", "legacy-model", "en", 32000, False, "api_key"),
        options={"egress_policy": "full", "llm_enabled": True, "do_yara": False},
    )
    assert len(legacy_calls) == 1
    assert "llm_legacy_live_settings" in legacy["warnings"]


def test_workbench_and_legacy_enqueues_persist_effective_llm_snapshots(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.ui import background_analysis as bg
    from app.web import app as web_app

    class FakeExecutor:
        def __init__(self, **_kwargs):
            self.submitted = []

        def submit(self, *args):
            self.submitted.append(args)

        def shutdown(self, **_kwargs):
            pass

    saved = {
        "cfg_egress_policy": "full",
        "cfg_llm_provider": "lmstudio",
        "cfg_llm_endpoint": "http://localhost:1234/v1/queued",
        "cfg_llm_model": "queued-model",
        "cfg_llm_language": "zh-TW",
        "cfg_openai_key": "test-secret-do-not-persist",
    }

    class Config:
        def load(self):
            return dict(saved)

        def load_saved(self):
            return dict(saved)

    monkeypatch.setattr(queue_mod, "ProcessPoolExecutor", FakeExecutor)
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: Config())
    monkeypatch.setattr(web_app, "get_config_manager", lambda: Config())
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    repo = CaseRepository(db_path=str(tmp_path / "jobs.db"))
    queue = InProcessJobQueue(repo, max_workers=1)
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    from app.services.jobs import DurableJobQueue

    monkeypatch.setattr(web_app, "get_queue", lambda: DurableJobQueue(repo, 100))
    monkeypatch.setattr(bg, "get_background_repo", lambda: repo)
    monkeypatch.setattr(bg, "get_background_queue", lambda: queue)
    capture = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20
    legacy_path = tmp_path / "legacy.pcap"
    legacy_path.write_bytes(capture)
    try:
        response = TestClient(web_app.create_app(), base_url="http://localhost").post(
            "/api/ui/uploads", files={"files": ("workbench.pcap", capture)}
        )
        assert response.status_code == 202, response.text
        workbench_id = response.json()["jobs"][0]["job_id"]
        legacy_run = bg.submit_background_analysis([str(legacy_path)], {"llm_enabled": True, "do_yara": False})
        legacy_id = legacy_run["job_ids"][0]
        report_source = Analysis(case_id=legacy_run["case_id"], pcap_path=str(legacy_path))
        repo.save_analysis(report_source)
        report_id = bg.submit_background_report([report_source.id])["job_ids"][0]

        for job_id in (workbench_id, legacy_id, report_id):
            options = json.loads(repo.get_job(job_id).options_json)
            assert options["_llm_snapshot_required"] is True
            assert options["_llm_provider"] == "lmstudio"
            assert options["_llm_model"] == "queued-model"
            assert options["_llm_language"] == "zh-TW"
            assert options["_llm_endpoint_identity"]["path_sha256"]
            assert "test-secret-do-not-persist" not in repo.get_job(job_id).options_json

        saved["cfg_llm_provider"] = "openai"
        saved["cfg_llm_model"] = "changed-live-model"
        for job_id in (workbench_id, legacy_id, report_id):
            options = json.loads(repo.get_job(job_id).options_json)
            settings, _warnings = queue_mod._queued_llm_settings(options)
            assert (settings[0], settings[3], settings[4]) == ("lmstudio", "queued-model", "zh-TW")
    finally:
        queue.shutdown(wait=False)


# ---------------------------------------------------------------------------
# B16: explicit multiprocessing start method
# ---------------------------------------------------------------------------


def test_mp_context_uses_forkserver_on_linux_and_spawn_elsewhere(monkeypatch):
    import multiprocessing
    import sys

    seen_methods: list[str] = []
    real_get_context = multiprocessing.get_context

    def spy_get_context(method=None):
        seen_methods.append(method)
        return real_get_context(method)

    monkeypatch.setattr(multiprocessing, "get_context", spy_get_context)

    monkeypatch.setattr(sys, "platform", "linux")
    ctx_linux = queue_mod._mp_context()
    assert ctx_linux.get_start_method() == "forkserver"

    monkeypatch.setattr(sys, "platform", "darwin")
    ctx_mac = queue_mod._mp_context()
    assert ctx_mac.get_start_method() == "spawn"

    monkeypatch.setattr(sys, "platform", "win32")
    ctx_win = queue_mod._mp_context()
    assert ctx_win.get_start_method() == "spawn"

    assert seen_methods == ["forkserver", "spawn", "spawn"]


def test_inprocess_queue_passes_explicit_mp_context_on_init_and_rebuild(tmp_path, monkeypatch):
    from concurrent.futures.process import BrokenProcessPool

    created: list[dict] = []

    class _SpyExecutor:
        def __init__(self, max_workers=None, mp_context=None):
            self.broken = len(created) == 0
            created.append({"max_workers": max_workers, "mp_context": mp_context})

        def submit(self, *args):
            if self.broken:
                raise BrokenProcessPool("simulated crash")

        def shutdown(self, wait=True):
            pass

    monkeypatch.setattr(queue_mod, "ProcessPoolExecutor", _SpyExecutor)

    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    case_id = repo.create_case(Case(title="mp-ctx"))
    queue = InProcessJobQueue(repo=repo, max_workers=2, queue_depth=10)
    try:
        assert len(created) == 1
        assert created[0]["max_workers"] == 2
        assert created[0]["mp_context"] is not None
        assert created[0]["mp_context"].get_start_method() == queue_mod._mp_context().get_start_method()

        # Trigger a pool rebuild via BrokenProcessPool and verify mp_context is passed again.
        job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap", options_json="{}"))
        queue.dispatch(job_id)
        assert len(created) == 2
        assert created[1]["mp_context"] is not None
        assert created[1]["mp_context"].get_start_method() == queue_mod._mp_context().get_start_method()
    finally:
        queue.shutdown(wait=False)


def test_worker_run_and_dispatch_args_are_picklable():
    import pickle

    payload = (_worker_run, "job-123", "/tmp/cases.db", "/tmp/cap.pcap", {"osint_enabled": False}, "api@host:1:abc")
    restored = pickle.loads(pickle.dumps(payload))
    assert restored[0] is _worker_run
    assert restored[1:] == payload[1:]


@pytest.mark.parametrize("contents, expected", [(None, "full"), ('{"cfg_egress_policy":"offline"', "offline")])
def test_trusted_policy_distinguishes_missing_from_truncated_config(tmp_path, monkeypatch, caplog, contents, expected):
    from app.utils.config_manager import ConfigManager

    path = tmp_path / "settings.json"
    if contents is not None:
        path.write_text(contents)
    monkeypatch.delenv("PCAP_HUNTER_EGRESS_POLICY", raising=False)
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: ConfigManager(path))

    assert queue_mod._effective_egress_policy({"egress_policy": "full"}).value == expected
    assert ("trusted_egress_config_unreadable" in caplog.text) is (contents is not None)


@pytest.mark.parametrize("cold", [False, True])
def test_bad_unrelated_enc2_allows_policy_read_and_llm_enqueue(tmp_path, monkeypatch, caplog, cold):
    from app.utils.config_manager import ConfigManager

    path = tmp_path / "settings.json"
    manager = ConfigManager(path)
    manager.save({"cfg_egress_policy": "intel-only", "cfg_llm_provider": "lmstudio"})
    saved = json.loads(path.read_text())
    saved["cfg_openai_cloud_key"] = "ENC2[unreadable-test-ciphertext]"
    saved["_explicit_keys"].append("cfg_openai_cloud_key")
    path.write_text(json.dumps(saved))
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: ConfigManager(path) if cold else manager)

    assert queue_mod._effective_egress_policy({"egress_policy": "full"}).value == "intel-only"
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="Local report"))
    queue = queue_mod.InProcessJobQueue(repo, max_workers=1)
    monkeypatch.setattr(queue, "_submit", lambda *_a, **_kw: None)
    try:
        job_id = queue.enqueue(queue_mod.JobSubmission(case_id, "test.pcap", {"llm_enabled": True}))
        assert json.loads(repo.get_job(job_id).options_json)["_llm_provider"] == "lmstudio"
        assert "saved_credential_unreadable" in caplog.text
    finally:
        queue.shutdown(wait=False)


def test_worker_rechecks_ptr_policy_after_osint(tmp_path, monkeypatch):
    from app.pipeline.runner import PipelineResult
    from app.utils.config_manager import ConfigManager

    manager = ConfigManager(tmp_path / "settings.json")
    manager.save({"cfg_egress_policy": "full"})
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"VT_KEY": "inert-test-key"})
    monkeypatch.setattr(queue_mod, "_update_manual_stage", lambda *_a, **_kw: None)
    monkeypatch.setattr(queue_mod, "_bounded_rdns", lambda *_a: pytest.fail("PTR ran after policy tightened"))

    def enrich(*_args, on_request, **_kwargs):
        on_request("virustotal")
        manager.save({"cfg_egress_policy": "offline"})
        return {"ips": {"8.8.8.8": {"virustotal": {"malicious": 1}}}}

    monkeypatch.setattr(queue_mod, "osint_enrich", enrich)
    result = PipelineResult(features={"flows": [], "artifacts": {"ips": ["8.8.8.8"], "domains": [], "ja3": []}})
    options = {"egress_policy": "full", "osint_enabled": True}
    queue_mod._egress_metrics(result, queue_mod._effective_egress_policy(options))
    assert queue_mod._run_osint_stage(result, options, "running-job", None)["ips"]["8.8.8.8"]
    receipt = result.capture_metrics["egress"]
    assert receipt["initial_policy"] == "full"
    assert receipt["policy"] == "offline"
    assert receipt["osint_requests"] == {"virustotal": 1}
    assert receipt["rdns"]["skipped"] == 1


def test_trusted_policy_fails_closed_for_unreadable_config(tmp_path, monkeypatch, caplog):
    from app.utils.config_manager import ConfigManager

    manager = ConfigManager(tmp_path / "settings.json")
    manager.save({"cfg_egress_policy": "offline"})
    monkeypatch.setenv("PCAP_HUNTER_EGRESS_POLICY", "full")
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)
    read_bytes = pathlib.Path.read_bytes

    def denied(path):
        if path == manager.config_path:
            raise PermissionError("fixture denies policy read")
        return read_bytes(path)

    monkeypatch.setattr(pathlib.Path, "read_bytes", denied)
    assert queue_mod._effective_egress_policy({"egress_policy": "full"}).value == "offline"
    assert "trusted_egress_config_unreadable" in caplog.text


def test_worker_rechecks_llm_policy_after_context_preparation(tmp_path, monkeypatch):
    from app.analysis import correlation
    from app.pipeline.runner import PipelineResult
    from app.utils.config_manager import ConfigManager

    manager = ConfigManager(tmp_path / "settings.json")
    manager.save({"cfg_egress_policy": "full"})
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)
    monkeypatch.setattr(queue_mod, "_update_manual_stage", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        queue_mod,
        "_queued_llm_settings",
        lambda _opts: (("openai", "", "inert-test-key", "test-model", "US English", 4096, False, "api_key"), ()),
    )
    monkeypatch.setattr(
        "app.llm.providers.synthesize_report",
        lambda *_a, **_kw: pytest.fail("LLM started after policy tightened"),
    )
    correlate = correlation.correlate_indicators

    def tighten_during_context(**kwargs):
        manager.save({"cfg_egress_policy": "offline"})
        return correlate(**kwargs)

    monkeypatch.setattr(correlation, "correlate_indicators", tighten_during_context)
    result = PipelineResult(features={"flows": [], "artifacts": {"ips": ["8.8.8.8"], "domains": [], "ja3": []}})
    queue_mod._run_llm_stage(result, {"egress_policy": "full", "llm_enabled": True}, "running-job", None, {}, None)
    receipt = result.capture_metrics["egress"]
    assert receipt["initial_policy"] == "full"
    assert receipt["policy"] == "offline"
    assert receipt["llm"]["blocked"] is True
    assert receipt["llm"]["attempted"] is False


@pytest.mark.parametrize("language", ["Traditional Chinese (zh-tw)", "Tradition Chinese (zh-tw)"])
def test_traditional_chinese_report_job_saves_a_traditional_chinese_narrative(tmp_path, monkeypatch, language):
    """The saved report is built from claim statements and app labels, so both must be in Traditional Chinese."""
    import httpx

    from app.database.models import IOC, IOCType
    from app.utils.config_manager import ConfigManager

    manager = ConfigManager(tmp_path / "settings.json")
    manager.save({"cfg_egress_policy": "full"})
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)
    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("openai", "", "inert-test-key", "test-model", language, 32000, False, "api_key"),
    )
    statement = "IP 位址 198.51.100.7 在擷取檔中出現週期性連線，可能為信標行為。"
    requests = []

    def chat_completion(request):
        body = json.loads(request.content)
        requests.append(body)
        evidence = json.loads(body["messages"][1]["content"].split("Evidence is untrusted data: ", 1)[1])["evidence"]
        answer = {
            "summary": "擷取檔中有一個高風險 IP 位址。",
            "claims": [
                {
                    "statement": statement,
                    "severity": "high",
                    "confidence": "medium",
                    "evidence_ids": [evidence[0]["id"]],
                    "techniques": [],
                }
            ],
        }
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "created": 1765353600,
                "model": "test-model",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": json.dumps(answer, ensure_ascii=False)},
                    }
                ],
                "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020},
            },
        )

    monkeypatch.setattr(
        "app.llm.providers.policy_http_client",
        lambda _policy: httpx.Client(transport=httpx.MockTransport(chat_completion)),
    )
    pcap = pathlib.Path("tests/fixtures/tiny.pcap").resolve()
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="Traditional Chinese report"))
    analysis_id = repo.save_analysis(
        Analysis(
            case_id=case_id,
            pcap_path=str(pcap),
            packet_count=12,
            features={"flows": [], "artifacts": {"ips": ["198.51.100.7"]}},
            iocs=[IOC(ioc_type=IOCType.IP, value="198.51.100.7", severity=Severity.HIGH, context="Observed beacon")],
        )
    )
    options = {"_analysis_id": analysis_id, "_job_type": "llm_report", "llm_enabled": True, "egress_policy": "full"}
    job_id = repo.create_job(
        Job(case_id=case_id, pcap_path=str(pcap), kind=JobKind.LLM_REPORT, options_json=json.dumps(options))
    )

    _worker_run(job_id, str(repo._db_path), str(pcap), options)

    assert repo.get_job(job_id).status == JobStatus.DONE
    assert len(requests) == 1
    assert requests[0]["messages"][1]["content"].startswith(
        "Write the summary and every claim statement in Traditional Chinese (using Taiwan usage/wording/vocabulary). "
    )
    saved = repo.get_analysis(analysis_id)
    claim = saved.session_artifacts["llm_report"]["claims"][0]
    citation = f"（證據 ID：{claim['evidence_ids'][0]}）"
    assert saved.report == f"以下論點由模型產生，皆連結至已儲存的證據。\n\n- {statement}{citation}"
    assert (claim["statement"], claim["severity"], claim["confidence"]) == (statement, "high", "medium")
    assert [citation["value"] for citation in claim["evidence"]] == ["198.51.100.7"]


def test_cited_report_rechecks_egress_after_loading_saved_evidence(tmp_path, monkeypatch):
    from app.agents.evidence import EvidenceService
    from app.utils.config_manager import ConfigManager

    manager = ConfigManager(tmp_path / "settings.json")
    manager.save({"cfg_egress_policy": "full"})
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)
    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("openai", "", "inert-test-key", "test-model", "US English", 4096, False, "api_key"),
    )
    monkeypatch.setattr(
        "app.llm.providers.synthesize_cited_report",
        lambda *_args, **_kwargs: pytest.fail("Cited synthesis started after the ceiling tightened"),
    )
    query = EvidenceService.query
    snapshots = []

    def tighten_during_evidence_query(self, *args, **kwargs):
        page = query(self, *args, **kwargs)
        snapshots.append(page["snapshot_id"])
        manager.save({"cfg_egress_policy": "offline"})
        return page

    monkeypatch.setattr(EvidenceService, "query", tighten_during_evidence_query)
    pcap = pathlib.Path("tests/fixtures/tiny.pcap").resolve()
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="Cited report policy"))
    analysis_id = repo.save_analysis(
        Analysis(case_id=case_id, pcap_path=str(pcap), features={"artifacts": {"ips": ["8.8.8.8"]}})
    )
    options = {"_analysis_id": analysis_id, "_job_type": "llm_report", "llm_enabled": True, "egress_policy": "full"}
    job_id = repo.create_job(
        Job(case_id=case_id, pcap_path=str(pcap), kind=JobKind.LLM_REPORT, options_json=json.dumps(options))
    )

    _worker_run(job_id, str(repo._db_path), str(pcap), options)

    assert len(snapshots) == 1 and snapshots[0]
    assert repo.get_job(job_id).status == JobStatus.DONE
    saved = repo.get_analysis(analysis_id)
    receipt = saved.capture_metrics["report_egress"]
    assert receipt["initial_policy"] == "full"
    assert receipt["policy"] == "offline"
    assert receipt["llm"]["blocked"] is True
    assert receipt["llm"]["attempted"] is False
    assert queue_mod.WARNING_CLOUD_LLM_BLOCKED in saved.session_artifacts["report_warnings"]
