"""Durable queue integration across the workbench and Integrations API."""

from __future__ import annotations

import json
import multiprocessing
import os
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta
from logging import WARNING
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.queue import JobSubmission
from app.database.job_store import JobLeaseLostError
from app.database.models import Analysis, Case, JobStatus
from app.database.repository import CaseRepository
from app.services import jobs
from app.utils import config_manager

CAPTURE = Path(__file__).parent / "fixtures" / "tiny.pcap"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    # A dispatcher remembers socket paths, including the temporary ones used by these tests.
    monkeypatch.setattr("app.security.capture_guard._configured_sockets", set())
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: False)
    monkeypatch.setattr(config_manager, "_config_manager", config_manager.ConfigManager(tmp_path / "settings.json"))
    return CaseRepository(str(tmp_path / "cases.db"))


def enqueue(repo, capture=CAPTURE):
    case_id = repo.create_case(Case(title="Lease test"))
    return jobs.DurableJobQueue(repo, queue_depth=10).enqueue(
        JobSubmission(case_id=case_id, pcap_path=str(capture.resolve()), options={"egress_policy": "offline"})
    )


def worker_exit(*args):
    os._exit(23)


def worker_with_test_config(job_id, db_path, *args):
    from app.api.queue import _worker_run

    os.environ["PCAP_HUNTER_CAPTURE_EXECUTION"] = "in-process"
    config_manager.get_config_manager(Path(db_path).with_name("settings.json"))
    with patch("app.security.capture_guard.docker_socket_present", return_value=False):
        _worker_run(job_id, db_path, *args)


def init_worker_with_socket_fixture():
    from app.security import capture_guard

    jobs._init_worker()
    socket = Path(os.environ["PCAP_HUNTER_DOCKER_SOCKET"])
    config_manager.get_config_manager(socket.with_name("settings.json"))
    capture_guard.sys = SimpleNamespace(platform="linux")
    capture_guard.docker_socket_present = socket.exists


@pytest.mark.parametrize("late_socket", [False, True], ids=["safe-child", "socket-visible-in-child"])
def test_running_pool_rechecks_dispatcher_validated_mode(repo, monkeypatch, tmp_path, late_socket):
    socket = tmp_path / "docker.sock"
    capture = tmp_path / "data" / "tiny.pcap"
    capture.parent.mkdir()
    capture.write_bytes(CAPTURE.read_bytes())
    mode = "PCAP_HUNTER_CAPTURE_EXECUTION"
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(capture.parent))
    monkeypatch.setenv("PCAP_HUNTER_DOCKER_SOCKET", str(socket))
    monkeypatch.setenv(mode, "container")
    monkeypatch.delenv("PCAP_HUNTER_JOB_IMAGE", raising=False)
    monkeypatch.setattr(jobs, "_mp_context", lambda: multiprocessing.get_context("spawn"))
    monkeypatch.setattr(jobs, "_init_worker", init_worker_with_socket_fixture)

    with jobs.JobsService(repo, max_workers=1) as service:
        isolated = enqueue(repo, capture)
        assert service.run_once()
        pool = service._analysis._executor
        assert pool.submit(os.getenv, mode).result(timeout=30) == "container"
        pid = pool.submit(os.getpid).result(timeout=30)
        assert "PCAP_HUNTER_JOB_IMAGE" in repo.get_job(isolated).error_detail

        monkeypatch.setenv(mode, "in-process")
        if late_socket:
            socket.touch()
        switched = enqueue(repo, capture)
        assert service.run_once()
        assert service._analysis._executor is pool
        assert pool.submit(os.getpid).result(timeout=30) == pid
        assert pool.submit(os.getenv, mode).result(timeout=30) == "container"

    job = repo.get_job(switched)
    if late_socket:
        assert job.status == JobStatus.FAILED
        assert "Docker socket" in job.error_detail
    else:
        assert job.status == JobStatus.DONE, job.error_detail
        assert json.loads(job.result_json)["capture_metrics"]["egress"]["capture_execution"] == "in-process"


def test_workbench_and_api_enqueue_to_one_pool(repo, monkeypatch, tmp_path):
    from app.api import deps
    from app.api.app import create_app as create_api
    from app.web.app import create_app as create_web

    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "jobs-key")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(repo._db_path))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("PCAP_HUNTER_JOBS_MODE", "external")
    for getter in (deps.get_repo, deps.get_queue, deps.get_settings, deps.get_key_repo):
        getter.cache_clear()

    try:
        with ThreadPoolExecutor(max_workers=2) as submitters:
            web = submitters.submit(
                TestClient(create_web(), base_url="http://localhost").post,
                "/api/ui/uploads?include_llm=false&egress_policy=offline",
                files={"files": ("tiny.pcap", CAPTURE.read_bytes())},
            )
            api = submitters.submit(
                TestClient(create_api()).post,
                "/api/v1/pcaps",
                headers={"Authorization": "Bearer jobs-key"},
                files={"pcap": ("tiny.pcap", CAPTURE.read_bytes())},
                data={"egress_policy": "offline"},
            )
            web, api = web.result(), api.result()
        assert web.status_code == api.status_code == 202, (web.text, api.text)
        ids = [web.json()["jobs"][0]["job_id"], api.json()["job_id"]]
        assert all(repo.get_job(job_id).status == JobStatus.QUEUED for job_id in ids)
        assert all("jobs service" in repo.get_job(job_id).progress_message for job_id in ids)

        with jobs.JobsService(repo, max_workers=1) as service:
            until = time.monotonic() + 30
            while time.monotonic() < until and any(repo.get_job(job_id).status != JobStatus.DONE for job_id in ids):
                service.run_once(execute=worker_with_test_config)
                time.sleep(0.02)
        for job_id in ids:
            job = repo.get_job(job_id)
            assert job.status == JobStatus.DONE, job.error_detail
            result = json.loads(job.result_json)
            assert result["capture_metrics"]["egress"]["capture_execution"] == "in-process"
            assert result["capture_metrics"]["egress"]["isolation"] == "none"
            saved = repo.get_analysis(result["analysis_id"])
            assert saved.session_artifacts["evidence_provenance"]["egress"]["capture_execution"] == "in-process"
            assert saved.session_artifacts["evidence_provenance"]["egress"]["isolation"] == "none"
    finally:
        for getter in (deps.get_repo, deps.get_queue, deps.get_settings, deps.get_key_repo):
            getter.cache_clear()


def test_claim_race_expiry_and_fencing(repo):
    job_id = enqueue(repo)
    start = threading.Barrier(2)

    def race():
        start.wait(timeout=5)
        return jobs.claim_job(repo, repo.get_job(job_id).id, expected_owner=None)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(race), pool.submit(race)
        leases = [lease for lease in (first.result(), second.result()) if lease is not None]
    assert len(leases) == 1
    old = leases[0]
    old_repo = CaseRepository(str(repo._db_path), job_lease=old)
    assert old_repo.touch_job_heartbeat(job_id)
    assert jobs.claim_job(repo, job_id, expected_owner=old.token) is None
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE jobs SET heartbeat_at=? WHERE id=?",
            ((datetime.now() - timedelta(hours=1)).isoformat(), job_id),
        )
    assert not old_repo.touch_job_heartbeat(job_id)
    new = jobs.claim_job(repo, job_id, expected_owner=old.token)
    assert new is not None and new.token != old.token
    assert not old_repo.complete_job(job_id, b'{"schema_version":1,"analysis_id":"old"}')
    old_repo.update_job_stage(job_id, "stale stage")
    assert repo.get_job(job_id).progress_stage is None
    with pytest.raises(JobLeaseLostError):
        old_repo.save_analysis(Analysis(case_id=repo.get_job(job_id).case_id, pcap_path=str(CAPTURE.resolve())))
    new_repo = CaseRepository(str(repo._db_path), job_lease=new)
    assert new_repo.complete_job(job_id, b'{"schema_version":1,"analysis_id":"new"}')
    assert json.loads(repo.get_job(job_id).result_json)["analysis_id"] == "new"


def test_cancel_queued_job_and_recover_after_worker_crash(repo):
    cancelled, crashed, next_job = enqueue(repo), enqueue(repo), enqueue(repo)
    assert jobs.cancel_queued_job(repo, cancelled)
    with jobs.JobsService(repo, max_workers=1) as service:
        service.run_once(execute=worker_exit)
        until = time.monotonic() + 30
        while time.monotonic() < until and repo.get_job(next_job).status != JobStatus.DONE:
            service.run_once(execute=worker_with_test_config)
            time.sleep(0.02)
    assert repo.get_job(cancelled).status == JobStatus.CANCELLED
    assert repo.get_job(crashed).error_code == "worker_crashed"
    assert repo.get_job(next_job).status == JobStatus.DONE


def test_shutdown_drains_in_flight_job_and_keeps_queued_job(repo):
    active, waiting = enqueue(repo), enqueue(repo)
    with jobs.JobsService(repo, max_workers=1) as service:
        service.run_once(execute=worker_with_test_config)
        assert repo.get_job(active).status == JobStatus.RUNNING
    assert repo.get_job(active).status == JobStatus.DONE
    assert repo.get_job(waiting).status == JobStatus.QUEUED


def worker_with_expired_deadline(*args):
    from app import config

    config.JOB_DEADLINE_SECONDS = 0
    worker_with_test_config(*args)


def test_worker_persists_partial_result_at_deadline(repo):
    job_id = enqueue(repo)
    with jobs.JobsService(repo, max_workers=1) as service:
        service.run_once(execute=worker_with_expired_deadline)
    job = repo.get_job(job_id)
    assert job.status == JobStatus.DONE, job.error_detail
    result = json.loads(job.result_json)
    assert "job_deadline" in result["warnings"]
    assert result["capture_metrics"]["egress"]["capture_execution"] == "in-process"
    assert result["capture_metrics"]["egress"]["isolation"] == "none"
    assert repo.analysis_exists(result["analysis_id"])


def test_standalone_workbench_uses_same_jobs_service(repo, monkeypatch, tmp_path):
    from app.api import deps
    from app.web.app import create_app

    monkeypatch.delenv("PCAP_HUNTER_JOBS_MODE", raising=False)
    run_once = jobs.JobsService.run_once
    monkeypatch.setattr(
        jobs.JobsService, "run_once", lambda service: run_once(service, execute=worker_with_test_config)
    )
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(repo._db_path))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("PCAP_HUNTER_API_WORKERS", "1")
    for getter in (deps.get_repo, deps.get_queue, deps.get_settings):
        getter.cache_clear()
    try:
        with TestClient(create_app(), base_url="http://localhost") as client:
            response = client.post(
                "/api/ui/uploads?include_llm=false&egress_policy=offline",
                files={"files": ("tiny.pcap", CAPTURE.read_bytes())},
            )
            assert response.status_code == 202, response.text
            job_id = response.json()["jobs"][0]["job_id"]
            until = time.monotonic() + 30
            while repo.get_job(job_id).status == JobStatus.QUEUED and time.monotonic() < until:
                time.sleep(0.02)
        job = repo.get_job(job_id)
        assert job.status == JobStatus.DONE, job.error_detail
    finally:
        for getter in (deps.get_repo, deps.get_queue, deps.get_settings):
            getter.cache_clear()


def test_container_failure_does_not_execute_in_process(repo, monkeypatch):
    from app.pipeline import runner
    from app.services import capture_job, job_worker

    job_id = enqueue(repo)
    job = repo.get_job(job_id)
    lease = jobs.claim_job(repo, job_id, expected_owner=job.owner_token)
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")

    def failed_container(*args, **kwargs):
        raise RuntimeError("Isolated capture failed with private path /private/capture.pcap")

    def unexpected_fallback(**kwargs):
        pytest.fail("Container execution must never fall back")

    monkeypatch.setattr(capture_job, "run_capture_job", failed_container)
    monkeypatch.setattr(runner, "run_pipeline", unexpected_fallback)
    job_worker._worker_run(job_id, str(repo._db_path), job.pcap_path, job_worker._job_options(job), lease=lease)
    job = repo.get_job(job_id)
    assert job.status == JobStatus.FAILED
    assert job.error_code == "pipeline_error"
    assert "/private/capture.pcap" not in job.error_detail
    assert job.result_json is None


@pytest.mark.parametrize(
    ("setting", "value", "docker_status"),
    [
        ("PCAP_HUNTER_JOB_IMAGE", None, None),
        ("PCAP_HUNTER_JOB_IMAGE", " ", None),
        ("PCAP_HUNTER_JOB_IMAGE", "missing-parser:latest", 404),
        ("PCAP_HUNTER_JOB_STAGING", None, None),
        ("PCAP_HUNTER_JOB_STAGING", "missing", None),
        ("PCAP_HUNTER_JOB_INPUT_STAGING", "missing", None),
        ("PCAP_HUNTER_DOCKER_SOCKET", "missing.sock", None),
        ("PCAP_HUNTER_JOB_STAGING_VOLUME", "missing-volume", 404),
    ],
)
def test_container_configuration_failure_is_actionable(
    repo, monkeypatch, tmp_path, caplog, setting, value, docker_status
):
    from app.pipeline import runner
    from app.services import job_worker
    from app.services.job_container import Docker, DockerError, DockerUnavailable

    for key in (
        "PCAP_HUNTER_JOB_INPUT_STAGING",
        "PCAP_HUNTER_JOB_INPUT_STAGING_VOLUME",
        "PCAP_HUNTER_JOB_STAGING_VOLUME",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(CAPTURE.parent))
    monkeypatch.setenv("PCAP_HUNTER_JOB_IMAGE", "pcap-hunter:latest")
    monkeypatch.setenv("PCAP_HUNTER_JOB_STAGING", str(tmp_path))
    if value is None:
        monkeypatch.delenv(setting)
    else:
        if setting in {"PCAP_HUNTER_JOB_STAGING", "PCAP_HUNTER_JOB_INPUT_STAGING", "PCAP_HUNTER_DOCKER_SOCKET"}:
            value = str(tmp_path / value)
        monkeypatch.setenv(setting, value)

    def docker_json(self, method, path):
        assert method == "GET"
        if setting == "PCAP_HUNTER_DOCKER_SOCKET":
            raise DockerUnavailable("Docker daemon is unreachable")
        if setting == "PCAP_HUNTER_JOB_IMAGE" and docker_status:
            assert path == "/images/missing-parser%3Alatest/json"
            raise DockerError(docker_status)
        if setting == "PCAP_HUNTER_JOB_STAGING_VOLUME":
            if path.startswith("/images/"):
                return {"Os": "linux", "Architecture": "arm64", "Id": "sha256:" + "a" * 64}
            if path == "/info":
                return {"SecurityOptions": ["name=seccomp,profile=builtin"]}
            if path.startswith("/containers/json?"):
                return []
            assert path == "/volumes/missing-volume"
            raise DockerError(docker_status)
        pytest.fail("Missing local configuration should be rejected before contacting Docker")

    def unexpected_fallback(**kwargs):
        pytest.fail("Container execution must never fall back")

    monkeypatch.setattr(Docker, "json", docker_json)
    monkeypatch.setattr(runner, "run_pipeline", unexpected_fallback)
    job_id = enqueue(repo)
    job = repo.get_job(job_id)
    lease = jobs.claim_job(repo, job_id, expected_owner=job.owner_token)

    job_worker._worker_run(job_id, str(repo._db_path), job.pcap_path, job_worker._job_options(job), lease=lease)

    job = repo.get_job(job_id)
    assert job.status == JobStatus.FAILED
    assert job.error_code == "capture_execution_unavailable"
    assert setting in job.error_detail
    assert "PCAP_HUNTER_CAPTURE_EXECUTION=in-process" in job.error_detail
    assert str(tmp_path) not in job.error_detail
    assert job.error_detail in caplog.text
    assert "KeyError" not in caplog.text
    assert job.result_json is None


def test_external_startup_refuses_in_process_with_docker_socket_on_linux(monkeypatch, tmp_path):
    monkeypatch.setattr("app.security.capture_guard._configured_sockets", set())
    socket = tmp_path / "docker.sock"
    socket.touch()
    monkeypatch.setattr("app.security.capture_guard.sys", SimpleNamespace(platform="linux"))
    monkeypatch.setenv("PCAP_HUNTER_DOCKER_SOCKET", str(socket))
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    monkeypatch.setattr(jobs, "configured_worker_count", lambda: pytest.fail("worker pool must not start"))
    with pytest.raises(ValueError, match="Docker socket"):
        jobs.main()


def test_macos_startup_warns_about_unisolated_parsing_with_docker_socket(monkeypatch, caplog):
    monkeypatch.setattr("app.security.capture_guard.sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: True)
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")

    jobs._prepare_capture_worker()

    assert ("app.services.jobs", WARNING, "In-process capture parsing is enabled without container isolation.") in (
        caplog.record_tuples
    )


def test_macos_job_warns_about_unisolated_parsing(repo, monkeypatch, caplog):
    from app.services import job_worker

    monkeypatch.setattr("app.security.capture_guard.sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: True)
    job_id = enqueue(repo)
    job = repo.get_job(job_id)
    lease = jobs.claim_job(repo, job_id, expected_owner=job.owner_token)

    job_worker._worker_run(job_id, str(repo._db_path), job.pcap_path, job_worker._job_options(job), lease=lease)

    assert repo.get_job(job_id).status == JobStatus.DONE
    assert (
        "app.services.job_worker",
        WARNING,
        f"Job {job_id}: running in-process capture parsing without container isolation.",
    ) in caplog.record_tuples


def test_container_worker_reconciles_on_startup(monkeypatch):
    calls = []
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    monkeypatch.setattr("app.services.capture_job.recover_upload_containers", lambda: calls.append("reconcile"))
    jobs._prepare_capture_worker()
    assert calls == ["reconcile"]


def test_dispatch_selects_current_capture_mode_without_allowing_socket_fallback(repo, monkeypatch):
    submitted = []

    class Executor:
        def submit(self, task, *args):
            submitted.append(task)
            return Future()

    service = jobs.JobsService(repo, 2)
    service._analysis._executor = Executor()
    socket = False
    monkeypatch.setattr("app.security.capture_guard.sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: socket)
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    enqueue(repo)
    assert service.run_once()
    assert submitted[0].keywords == {"capture_mode": "container"}

    socket = True
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    blocked = enqueue(repo)
    assert not service.run_once()
    job = repo.get_job(blocked)
    assert job.status == JobStatus.FAILED
    assert job.error_code == "capture_execution_unavailable"
    assert "Docker socket" in job.error_detail
    assert len(submitted) == 1


def test_idle_service_retries_orphan_recovery_after_docker_returns(repo, monkeypatch):
    from app.services.job_container import DockerUnavailable

    clock = 0.0
    calls = []

    class Stop:
        def is_set(self):
            return clock >= 3 * jobs.JOB_SWEEP_INTERVAL_SECONDS

        def wait(self, interval):
            nonlocal clock
            clock += jobs.JOB_SWEEP_INTERVAL_SECONDS

    def reconcile():
        calls.append(clock)
        if len(calls) == 1:
            raise DockerUnavailable("daemon down")

    monkeypatch.setattr(jobs.time, "monotonic", lambda: clock)
    monkeypatch.setattr("app.services.capture_job.recover_upload_containers", reconcile)
    jobs.JobsService(repo, 1).serve(Stop())
    assert calls == [0, jobs.JOB_SWEEP_INTERVAL_SECONDS, 2 * jobs.JOB_SWEEP_INTERVAL_SECONDS]


def test_workbench_requires_recent_dispatcher_poll_even_when_queue_is_idle(repo, monkeypatch):
    from app.web.state import build_workbench_state

    monkeypatch.setenv("PCAP_HUNTER_JOBS_MODE", "external")
    monkeypatch.setattr("app.web.state.shutil.which", lambda _: "/available")

    def healthy():
        return build_workbench_state(repo)["system"]["healthy"]

    assert not healthy()
    stop = threading.Event()
    monkeypatch.setattr(stop, "wait", lambda _: stop.set())
    jobs.JobsService(repo, 1).serve(stop)
    assert healthy()
    future = time.time() + 3600
    monkeypatch.setattr(jobs.time, "time", lambda: future)
    assert not healthy()


@pytest.mark.parametrize("export_first", [False, True])
def test_exports_and_analyses_have_independent_worker_slots(repo, monkeypatch, export_first):
    from app.database.models import Job, JobKind

    release = threading.Event()
    monkeypatch.setattr(jobs, "ProcessPoolExecutor", lambda max_workers, **kw: ThreadPoolExecutor(max_workers))

    def hold(job_id, *args):
        assert release.wait(10)
        repo.complete_job(job_id, b"{}")

    case_id = repo.create_case(Case(title="Reserved slot"))

    def enqueue_kind(export):
        kind = JobKind.SUPPORTING_EXPORT if export else JobKind.ANALYSIS
        return repo.create_job(Job(case_id=case_id, pcap_path=str(CAPTURE), kind=kind))

    with jobs.JobsService(repo, max_workers=1) as service:
        try:
            first = enqueue_kind(export_first)
            waiting = enqueue_kind(export_first)
            assert service.run_once(execute=hold)
            other = enqueue_kind(not export_first)
            assert service.run_once(execute=hold)
            assert repo.get_job(first).status == repo.get_job(other).status == JobStatus.RUNNING
            assert repo.get_job(waiting).status == JobStatus.QUEUED
            assert not service.run_once(execute=hold)
        finally:
            release.set()
