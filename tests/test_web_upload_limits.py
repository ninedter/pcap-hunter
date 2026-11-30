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
