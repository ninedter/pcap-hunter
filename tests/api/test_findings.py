"""Finding read and benign disposition APIs share one persisted view."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.contracts.findings import Finding
from app.database.models import Analysis, Case


@pytest.fixture
def clients(monkeypatch, tmp_path):
    from app.api.deps import get_queue, get_repo, get_settings
    from app.web import app as web_app

    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "cases.db"))
    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()
    repo = get_repo()
    case_id = repo.create_case(Case(title="findings"))
    finding = Finding.create(
        detector="dns_dga",
        detector_version="1",
        key={"domain": "noise.test"},
        category="dns",
        severity="high",
        confidence=0.8,
        title="Generated domain",
        summary="DGA",
        entities={"domains": ["noise.test"]},
    )
    analysis = Analysis(
        case_id=case_id, pcap_path="capture.pcap", features={"flows": [], "artifacts": {}}, findings=[finding]
    )
    repo.save_analysis(analysis)
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    from app.api.app import create_app

    yield (
        TestClient(web_app.create_app(), base_url="http://localhost"),
        TestClient(create_app()),
        repo,
        analysis,
        finding,
    )
    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()


def test_ui_suppression_lists_visible_finding_and_supports_filter(clients):
    ui, _api, _repo, analysis, finding = clients
    path = f"/api/ui/analyses/{analysis.id}/findings"
    assert ui.get(path).json()["findings"][0]["id"] == finding.id
    response = ui.post(
        f"{path}/{finding.id}/suppress",
        json={"scope": "finding", "reason": "Known test traffic"},
    )
    assert response.status_code == 201
    assert response.json()["actor"] == "local analyst"
    assert ui.get(path, params={"suppressed": True}).json()["findings"][0]["suppression_reason"] == "Known test traffic"
    assert ui.get(path, params={"suppressed": False}).json()["findings"] == []


def test_integrations_api_requires_auth_and_records_key_identity(clients):
    _ui, api, repo, analysis, finding = clients
    path = f"/api/v1/analyses/{analysis.id}/findings"
    assert api.get(path).status_code == 401
    headers = {"Authorization": "Bearer MAIN"}
    assert api.get(path, headers=headers).json()["findings"][0]["id"] == finding.id
    created = api.post(
        f"{path}/{finding.id}/suppress",
        headers=headers,
        json={"scope": "detector_entity", "entity_type": "domains", "entity_value": "noise.test", "reason": "Approved"},
    )
    assert created.status_code == 201
    assert created.json()["actor"] == "env:main"
    assert repo.list_finding_suppression_audit(created.json()["id"])[0]["actor"] == "env:main"
    assert api.get(path, headers=headers).json()["findings"][0]["suppressed"] is True
