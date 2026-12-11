"""Workbench upload limits match the backend contract."""

from __future__ import annotations

from dataclasses import replace

from fastapi.testclient import TestClient

from app.api.settings import APISettings
from app.database.repository import CaseRepository
from app.utils.config_manager import ConfigManager
from app.web import app as web_app


def test_bootstrap_advertises_configured_upload_limits(monkeypatch, tmp_path):
    settings = replace(APISettings.from_env(), max_pcap_bytes=37)
    monkeypatch.setattr(web_app, "get_settings", lambda: settings)
    monkeypatch.setattr(web_app, "get_repo", lambda: CaseRepository(db_path=str(tmp_path / "cases.db")))
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: ConfigManager(tmp_path / "config.json"))

    response = TestClient(web_app.create_app(), base_url="http://localhost").get("/api/ui/bootstrap")

    assert response.status_code == 200
    assert response.json()["upload_limits"] == {
        "maxFiles": 50,
        "maxFileBytes": 37,
        "maxTotalBytes": 5 * 1024**3,
    }


def test_upload_rejects_batch_over_advertised_total_before_creating_case(monkeypatch, tmp_path):
    monkeypatch.setattr(web_app, "MAX_CAPTURE_TOTAL_BYTES", 40)
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "get_settings", lambda: replace(APISettings.from_env(), max_pcap_bytes=100))
    capture = b"\xd4\xc3\xb2\xa1" + b"x" * 20

    response = TestClient(web_app.create_app(), base_url="http://localhost").post(
        "/api/ui/uploads",
        files=[("files", ("one.pcap", capture)), ("files", ("two.pcap", capture))],
    )

    assert response.status_code == 413
    assert repo.list_cases() == []


def test_collision_preserves_existing_case(monkeypatch, tmp_path):
    from app.database.models import Case
    from app.services.jobs import DurableJobQueue

    repo = CaseRepository(str(tmp_path / "cases.db"))
    from types import SimpleNamespace
    from uuid import UUID

    first = "1" * 32
    for identifier in (first[:8], first):
        repo.create_case(Case(id=identifier, title="Existing investigation"))
    monkeypatch.setattr(web_app, "_pipeline_options", lambda *args: {"llm_enabled": False})
    ids = iter([UUID(hex=first), UUID(hex="2" * 32)])
    monkeypatch.setattr(web_app, "uuid", SimpleNamespace(uuid4=lambda: next(ids)))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "get_queue", lambda: DurableJobQueue(repo, 5))
    client = TestClient(web_app.create_app(), base_url="http://localhost")
    response = client.post("/api/ui/uploads", files={"files": ("new.pcap", bytes.fromhex("d4c3b2a1") + bytes(20))})
    for identifier in (first[:8], first):
        assert repo.get_case(identifier).title == "Existing investigation"
    assert response.status_code == 202
    assert response.json()["case_id"] == "2" * 32


def test_full_batch_is_never_visible_before_rejection(monkeypatch, tmp_path):
    from app.services.jobs import DurableJobQueue

    repo = CaseRepository(str(tmp_path / "cases.db"))
    monkeypatch.setattr(web_app, "_pipeline_options", lambda *args: {"llm_enabled": False})
    queue = DurableJobQueue(repo, 1)
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "get_queue", lambda: queue)
    seen = []
    real = queue.enqueue

    def observe(submission):
        result = real(submission)
        seen.extend(repo.list_dispatchable_jobs(10))
        return result

    monkeypatch.setattr(queue, "enqueue", observe)
    client = TestClient(web_app.create_app(), base_url="http://localhost")
    file = ("one.pcap", bytes.fromhex("d4c3b2a1") + bytes(20))
    response = client.post("/api/ui/uploads", files=[("files", file), ("files", file)])
    assert response.status_code == 503
    assert not seen and not repo.list_jobs() and not repo.list_cases()
    assert not list((tmp_path / "uploads").iterdir())


def test_path_llm_requires_json_boolean(monkeypatch, tmp_path):
    from app.services.jobs import DurableJobQueue

    repo = CaseRepository(str(tmp_path / "cases.db"))
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "get_queue", lambda: DurableJobQueue(repo, 1))
    monkeypatch.setattr(web_app, "_pipeline_options", lambda *args: {"llm_enabled": False})
    capture = tmp_path / "input.pcap"
    capture.write_bytes(bytes.fromhex("d4c3b2a1") + bytes(20))
    response = TestClient(web_app.create_app(), base_url="http://localhost").post(
        "/api/ui/paths", json={"paths": [str(capture)], "include_llm": "false"}
    )
    assert response.status_code == 422
    assert not repo.list_cases()


def test_second_job_insert_failure_rolls_back_case_and_batch(monkeypatch, tmp_path):
    from app.services.jobs import DurableJobQueue

    repo = CaseRepository(str(tmp_path / "cases.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "_pipeline_options", lambda *args: {"llm_enabled": False})
    monkeypatch.setattr(web_app, "get_queue", lambda: DurableJobQueue(repo, 2))
    insert_job = repo._insert_job
    seen = []

    def fail_second(conn, job):
        if conn.execute("SELECT count(*) FROM jobs").fetchone()[0]:
            seen.append((repo.get_case(job.case_id), repo.list_dispatchable_jobs(2)))
            raise RuntimeError("simulated second insert failure")
        insert_job(conn, job)

    monkeypatch.setattr(repo, "_insert_job", fail_second)
    file = ("input.pcap", bytes.fromhex("d4c3b2a1") + bytes(20))
    response = TestClient(web_app.create_app(), base_url="http://localhost").post(
        "/api/ui/uploads", files=[("files", file), ("files", file)]
    )
    assert response.status_code == 500
    assert seen == [(None, [])]
    assert not repo.list_cases() and not repo.list_jobs() and not list((tmp_path / "uploads").iterdir())
