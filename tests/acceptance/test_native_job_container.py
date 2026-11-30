"""Opt-in upload-to-persistence acceptance against a built runtime image."""

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api import deps, queue
from app.api.app import create_app as create_api
from app.database.models import JobStatus
from app.database.repository import CaseRepository
from app.services.job_container import Docker
from app.utils import config_manager
from app.web.app import create_app as create_web

IMAGE = os.environ.get("PCAP_HUNTER_ACCEPTANCE_JOB_IMAGE")
CAPTURE = Path(__file__).parents[1] / "fixtures" / "e2e_small.pcap"


@pytest.mark.skipif(not IMAGE, reason="requires an explicitly selected local runtime image and Docker daemon")
def test_upload_routes_use_real_isolated_parsers(tmp_path, monkeypatch):
    from app.services.jobs import claim_job

    db = tmp_path / "cases.db"
    staging = tmp_path / "staging"
    staging.mkdir()
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(db))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PCAP_HUNTER_JOBS_MODE", "external")
    monkeypatch.delenv("PCAP_HUNTER_CAPTURE_EXECUTION", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_JOB_IMAGE", IMAGE)
    monkeypatch.setenv("PCAP_HUNTER_JOB_STAGING", str(staging))
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "acceptance-secret")
    monkeypatch.setattr(config_manager, "_config_manager", config_manager.ConfigManager(tmp_path / "settings.json"))
    rules = tmp_path / "data" / "yara_rules"
    rules.mkdir(parents=True)
    (rules / "nonempty.yar").write_text("rule NonemptyCaptureArtifact { condition: filesize > 0 }")
    request = Docker.request
    started = []

    def inspect_started_parser(engine, method, path, *args, **kwargs):
        response = request(engine, method, path, *args, **kwargs)
        if method == "POST" and path.startswith("/containers/") and path.endswith("/start"):
            container = path.removesuffix("/start")
            inspected = engine.json("GET", container + "/json")
            host = inspected["HostConfig"]
            assert host["NetworkMode"] == "none"
            assert host["ReadonlyRootfs"]
            assert host["Init"]
            assert inspected["Config"]["User"] == "1000:1000"
            assert all(not item.startswith("PCAP_HUNTER_API_KEY=") for item in inspected["Config"]["Env"])
            assert {(mount["Destination"], mount["RW"]) for mount in inspected["Mounts"]} == {
                ("/job/capture.pcap", False),
                ("/job/results", True),
            }
            started.append(container)
        return response

    monkeypatch.setattr(Docker, "request", inspect_started_parser)
    cached = (deps.get_repo, deps.get_queue, deps.get_settings, deps.get_key_repo)
    for getter in cached:
        getter.cache_clear()
    try:
        web = TestClient(create_web(), base_url="http://localhost").post(
            "/api/ui/uploads?include_llm=false&egress_policy=offline",
            files={"files": (CAPTURE.name, CAPTURE.read_bytes())},
        )
        api = TestClient(create_api()).post(
            "/api/v1/pcaps",
            headers={"Authorization": "Bearer acceptance-secret"},
            files={"pcap": (CAPTURE.name, CAPTURE.read_bytes())},
            data={"egress_policy": "offline"},
        )
        assert web.status_code == api.status_code == 202, (web.text, api.text)
        repo = CaseRepository(str(db))
        for job_id in (web.json()["jobs"][0]["job_id"], api.json()["job_id"]):
            job = repo.get_job(job_id)
            lease = claim_job(repo, job.id, expected_owner=job.owner_token)
            assert lease is not None
            queue._worker_run(job.id, str(db), job.pcap_path, queue._job_options(job), None, lease)
            job = repo.get_job(job.id)
            assert job.status == JobStatus.DONE, job.error_detail
            result = json.loads(job.result_json)
            assert result["packet_count"] > 0
            assert {"pcap_count", "pyshark_pass", "zeek"} <= set(result["stages_run"]), result["warnings"]
            receipt = result["capture_metrics"]["egress"]
            assert receipt["capture_execution"] == "container"
            assert receipt["policy"] == "offline"
            saved = repo.get_analysis(result["analysis_id"])
            assert saved.session_artifacts["evidence_provenance"]["egress"] == receipt
            restored = {item["path"] for item in saved.session_artifacts["carved"]}
            assert restored and all(Path(item).is_file() for item in restored)
            matches = [match for row in saved.yara_results["results"] for match in row["matches"]]
            assert any(match["rule_name"] == "NonemptyCaptureArtifact" for match in matches)
            assert all(match["file_path"] in restored for match in matches)
        assert len(set(started)) == 2
        assert all(Docker().json("GET", container + "/json", missing=True) is None for container in started)
        assert not list(staging.iterdir())
    finally:
        for getter in cached:
            getter.cache_clear()
