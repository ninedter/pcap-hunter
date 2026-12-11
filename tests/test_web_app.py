import json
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
        lambda case_id, repo, analysis_id: Response(b"%PDF-test", media_type="application/pdf"),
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


@pytest.mark.parametrize("extension", ["html", "pdf"])
def test_selected_report_uses_only_requested_case_analysis(monkeypatch, tmp_path, extension):
    from types import SimpleNamespace

    from app.database.models import Analysis, Case, Job
    from app.reports.pdf_generator import PDFReportGenerator

    client = _client(monkeypatch, tmp_path)
    repo = web_app.get_repo()
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda _: True))
    reports = []

    def render(generator, **inputs):
        reports.append(inputs["report_md"])
        return SimpleNamespace(content=(generator.config.title + " " + inputs["report_md"]).encode())

    monkeypatch.setattr(PDFReportGenerator, "generate", render)
    case_id = repo.create_case(Case(title="Batch analysis"))
    other_case = repo.create_case(Case(title="Other"))
    for aid, cid, day in [("older", case_id, 1), ("newer", case_id, 2), ("foreign", other_case, 3)]:
        path = f"/data/{cid}_{day}.pcapng"
        repo.save_analysis(
            Analysis(id=aid, case_id=cid, analyzed_at=datetime(2026, 1, day), pcap_path=path, report=f"Narrative {aid}")
        )
        repo.create_job(
            Job(case_id=cid, pcap_path=path, options_json=json.dumps({"display_name": f"{aid} Office.pcapng"}))
        )
    url = f"/api/ui/cases/{case_id}/report.{extension}"
    for aid in ("older", "newer", "older"):
        rendered = client.get(url, params={"analysis_id": aid})
        assert rendered.status_code == 200
        assert f"Narrative {aid}" in rendered.text and f"{aid} Office.pcapng" in rendered.text
        if extension == "pdf":
            assert f"case_{case_id}_{aid}.pdf" in rendered.headers["content-disposition"]
    if extension == "pdf":
        assert reports == ["Narrative older", "Narrative newer"]
    for _ in range(2):
        latest = client.get(url)
        assert latest.status_code == 200 and "Narrative newer" in latest.text
    if extension == "pdf":
        assert reports == ["Narrative older", "Narrative newer", "Narrative newer"]
    assert client.get(url, params={"analysis_id": "foreign"}).status_code == 404
    assert client.get(url, params={"analysis_id": "missing"}).status_code == 404


def test_remove_selected_report_caches_keeps_other_cases_and_files(tmp_path):
    from hashlib import sha256

    from app.api.routers.cases import remove_selected_report_caches

    def name(case):
        return f"selected-{sha256(case.encode()).hexdigest()}-{sha256(b'analysis').hexdigest()}.pdf"

    owned = tmp_path / name("case.a")
    marker = owned.with_suffix(".pdf.findings")
    others = [tmp_path / name("caseXa"), tmp_path / (owned.name + ".other")]
    for path in [owned, marker, *others]:
        path.touch()
    remove_selected_report_caches(tmp_path, "case.a")
    assert not owned.exists() and not marker.exists()
    assert all(path.exists() for path in others)


@pytest.mark.parametrize("extension", ["html", "pdf"])
def test_selected_report_observes_finding_dispositions(monkeypatch, tmp_path, extension):
    from types import SimpleNamespace

    from app.database.models import Analysis, Case
    from app.detectors.registry import DetectionContext, run_detectors
    from app.reports.pdf_generator import PDFReportGenerator

    client = _client(monkeypatch, tmp_path)
    repo = web_app.get_repo()
    case_id = repo.create_case(Case(title="Detector review"))
    for day, aid in enumerate(("earlier", "later"), 1):
        ip = f"192.0.2.{day}"
        findings, versions = run_detectors(
            DetectionContext(features={}, osint={"ips": {ip: {"greynoise": {"classification": "malicious"}}}})
        )
        repo.save_analysis(
            Analysis(
                id=aid,
                case_id=case_id,
                analyzed_at=datetime(2026, 1, day),
                findings=findings,
                detector_versions=versions,
            )
        )
    finding = repo.get_analysis("earlier").findings[0]
    calls = []

    def render(generator, *, findings, **other_inputs):
        receipt = [(item.id, item.suppressed, item.suppression_reason) for item in findings]
        calls.append(receipt)
        body = json.dumps(receipt)
        return body if extension == "html" else SimpleNamespace(content=body.encode())

    method = "render_html_document" if extension == "html" else "generate"
    monkeypatch.setattr(PDFReportGenerator, method, render)
    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda _: True))
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    url = f"/api/ui/cases/{case_id}/report.{extension}?analysis_id=earlier"
    for _ in range(2):
        response = client.get(url)
        assert response.status_code == 200
        assert response.json() == [[finding.id, False, None]]
    if extension == "pdf":
        assert len(calls) == 1

    repo.mark_finding_benign(
        analysis_id="earlier", finding_id=finding.id, scope="finding", reason="Approved service", actor="analyst"
    )
    for _ in range(2):
        response = client.get(url)
        assert response.status_code == 200
        assert response.json() == [[finding.id, True, "Approved service"]]
    if extension == "pdf":
        assert len(calls) == 2
