"""Opt-in upload-to-persistence acceptance against a built runtime image."""

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api import deps, queue
from app.database.models import JobStatus
from app.database.repository import CaseRepository
from app.web.app import create_app

IMAGE = os.environ.get("PCAP_HUNTER_ACCEPTANCE_JOB_IMAGE")
CAPTURE = Path(__file__).parents[1] / "fixtures" / "tiny.pcap"


@pytest.mark.skipif(not IMAGE, reason="requires an explicitly selected local runtime image and Docker daemon")
def test_workbench_upload_is_parsed_in_real_container(tmp_path, monkeypatch):
    from app.services.jobs import claim_job

    db = tmp_path / "cases.db"
    staging = tmp_path / "staging"
    staging.mkdir()
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(db))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PCAP_HUNTER_JOBS_MODE", "external")
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    monkeypatch.setenv("PCAP_HUNTER_JOB_IMAGE", IMAGE)
    monkeypatch.setenv("PCAP_HUNTER_JOB_STAGING", str(staging))
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "acceptance-secret")
    cached = (deps.get_repo, deps.get_queue, deps.get_settings, deps.get_key_repo)
    for getter in cached:
        getter.cache_clear()
    try:
        response = TestClient(create_app(), base_url="http://localhost").post(
            "/api/ui/uploads?include_llm=false&egress_policy=offline",
            files={"files": ("tiny.pcap", CAPTURE.read_bytes())},
        )
        assert response.status_code == 202, response.text
        repo = CaseRepository(str(db))
        job = repo.get_job(response.json()["jobs"][0]["job_id"])
        lease = claim_job(repo, job.id, expected_owner=job.owner_token)
        assert lease is not None
        queue._worker_run(job.id, str(db), job.pcap_path, queue._job_options(job), None, lease)
        job = repo.get_job(job.id)
        assert job.status == JobStatus.DONE, job.error_detail
        result = json.loads(job.result_json)
        assert result["packet_count"] > 0
        assert result["capture_metrics"]["egress"]["capture_execution"] == "container"
        assert result["capture_metrics"]["egress"]["policy"] == "offline"
        assert repo.analysis_exists(result["analysis_id"])
        assert not list(staging.iterdir())
    finally:
        for getter in cached:
            getter.cache_clear()
