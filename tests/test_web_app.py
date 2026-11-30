from datetime import datetime
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from fastapi.responses import Response
from fastapi.testclient import TestClient

from app.database.repository import CaseRepository
from app.utils.config_manager import ConfigManager
from app.web import app as web_app


def _client(monkeypatch, tmp_path) -> TestClient:
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    return TestClient(web_app.create_app(), base_url="http://localhost")


def test_web_uploads_follow_the_current_data_root_and_explicit_override(monkeypatch, tmp_path):
    root = tmp_path / "new-data"
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(root))
    monkeypatch.delenv("PCAP_HUNTER_API_UPLOADS_DIR", raising=False)

    assert web_app._uploads_dir() == (root / "api_uploads").resolve()

    override = tmp_path / "override-uploads"
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(override))
    assert web_app._uploads_dir() == override.resolve()


def test_capture_path_uses_current_data_root_and_rejects_stale_or_symlinked_roots(monkeypatch, tmp_path):
    old_root = tmp_path / "old-data"
    new_root = tmp_path / "new-data"
    old_root.mkdir()
    new_root.mkdir()
    old_capture = old_root / "old.pcap"
    new_capture = new_root / "new.pcap"
    old_capture.write_bytes(b"pcap")
    new_capture.write_bytes(b"pcap")
    (new_root / "escape.pcap").symlink_to(old_capture)
    monkeypatch.setattr(web_app.C, "ALLOWED_PCAP_DIRS", [old_root, tmp_path / "pcaps", tmp_path / "mount"])
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(new_root))

    assert web_app._allowed_capture_path(str(new_capture)) == new_capture.resolve()
    for rejected in (old_capture, new_root / "escape.pcap"):
        with pytest.raises(HTTPException) as exc:
            web_app._allowed_capture_path(str(rejected))
        assert exc.value.status_code == 403


def test_geo_picker_resolves_taipei_coordinates(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)

    assert "Asia" in client.get("/api/ui/geo/continents").json()["items"]
    assert "Taiwan" in client.get("/api/ui/geo/countries", params={"continent": "Asia"}).json()["items"]
    assert "Taipei" in client.get("/api/ui/geo/cities", params={"country": "Taiwan"}).json()["items"]

    location = client.get("/api/ui/geo/location", params={"country": "Taiwan", "city": "Taipei"})
    assert location.status_code == 200
    assert 24 < location.json()["latitude"] < 26
    assert 120 < location.json()["longitude"] < 122


def test_local_pdf_route_uses_shared_report_generator(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)
    monkeypatch.setattr(
        web_app,
        "build_case_report_response",
        lambda case_id, repo: Response(b"%PDF-test", media_type="application/pdf"),
    )

    response = client.get("/api/ui/cases/case-001/report.pdf")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF")


def test_whois_route_returns_json_safe_domain_record(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)
    manager = ConfigManager(tmp_path / "config.json")
    manager.set("cfg_egress_policy", "intel-only")
    monkeypatch.setattr(web_app, "get_config_manager", lambda: manager)
    monkeypatch.setattr(
        web_app,
        "get_whois_info",
        lambda target: {
            "domain_name": target,
            "creation_date": datetime(1995, 8, 14),
            "name_servers": {"A", "B"},
            "registrar_lookup_status": "failed",
        },
    )

    response = client.get("/api/ui/whois", params={"target": "Example.com."})

    assert response.status_code == 200
    assert response.json()["target"] == "example.com"
    assert response.json()["record"]["creation_date"] == "1995-08-14T00:00:00"
    assert sorted(response.json()["record"]["name_servers"]) == ["A", "B"]
    assert response.json()["record"]["registrar_lookup_status"] == "failed"


@pytest.mark.parametrize("saved_policy", [None, "offline"])
@pytest.mark.parametrize("target", ["example.com", "1.1.1.1"])
def test_whois_route_blocks_offline_domain_and_ip_lookups(monkeypatch, tmp_path, saved_policy, target):
    client = _client(monkeypatch, tmp_path)
    manager = ConfigManager(tmp_path / "config.json")
    monkeypatch.setattr(web_app, "get_config_manager", lambda: manager)
    monkeypatch.delenv("PCAP_HUNTER_EGRESS_POLICY", raising=False)
    if saved_policy is not None:
        manager.set("cfg_egress_policy", saved_policy)
        monkeypatch.setenv("PCAP_HUNTER_EGRESS_POLICY", "full")
    lookup = MagicMock(return_value={"name": target})
    monkeypatch.setattr(web_app, "get_whois_info", lookup)

    response = client.get("/api/ui/whois", params={"target": target, "egress_policy": "full"})

    assert response.status_code == 403
    assert "offline egress policy" in response.json()["detail"]
    lookup.assert_not_called()


def test_whois_route_rejects_private_ip_without_lookup(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)

    def lookup(target):
        raise AssertionError("lookup should not run")

    monkeypatch.setattr(web_app, "get_whois_info", lookup)

    response = client.get("/api/ui/whois", params={"target": "192.168.1.10"})

    assert response.status_code == 422


def test_cross_site_case_and_model_requests_are_blocked_before_side_effects(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)

    def unexpected_discovery(*args, **kwargs):
        raise AssertionError("An untrusted website must not initiate provider requests")

    monkeypatch.setattr(web_app, "_discover_llm_models", unexpected_discovery)
    headers = {"Origin": "https://attacker.example", "Content-Type": "text/plain"}
    created = client.post("/api/ui/cases", content='{"title":"untrusted"}', headers=headers)
    models = client.post("/api/ui/llm/models", content='{"provider":"lmstudio"}', headers=headers)

    assert created.status_code == 403
    assert models.status_code == 403
    assert web_app.get_repo().list_cases() == []
