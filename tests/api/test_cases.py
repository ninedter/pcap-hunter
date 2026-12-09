# tests/api/test_cases.py
"""Tests for GET/DELETE /api/v1/cases/{id} and /report.pdf endpoints."""

from __future__ import annotations

import concurrent.futures
import os
import pathlib
import sqlite3
import time
from datetime import UTC
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

# Import pdf_generator FIRST so its dyld path fix runs before weasyprint is touched (macOS).
from app.reports.pdf_generator import WEASYPRINT_AVAILABLE  # noqa: F401


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))

    from app.api.deps import get_queue, get_repo, get_settings

    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()

    from app.api.app import create_app

    yield TestClient(create_app())

    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()


def test_get_case_returns_dict(client):
    from app.api.deps import get_repo
    from app.database.models import Case

    case_id = get_repo().create_case(Case(title="x"))

    r = client.get(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == case_id
    assert body["title"] == "x"


def test_get_unknown_case_returns_404(client):
    r = client.get("/api/v1/cases/zzzz9999", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 404


def test_report_pdf_returns_404_when_missing(client):
    from app.api.deps import get_repo
    from app.database.models import Case

    case_id = get_repo().create_case(Case(title="x"))

    r = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 404


def test_delete_case_no_job(client):
    from app.api.deps import get_repo
    from app.database.models import Case

    case_id = get_repo().create_case(Case(title="x"))

    r = client.delete(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 204
    assert r.content == b"", f"204 must have an empty body (RFC 7230); got {r.content!r}"
    assert get_repo().get_case(case_id) is None


def test_delete_case_with_queued_job_cancels_it(client):
    from app.api.deps import get_repo
    from app.database.models import Case, Job

    repo = get_repo()
    case_id = repo.create_case(Case(title="x"))
    repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))

    r = client.delete(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 204
    assert repo.get_case(case_id) is None


def test_delete_case_with_running_job_returns_409(client):
    from app.api.deps import get_repo
    from app.database.models import Case, Job, JobStatus

    repo = get_repo()
    case_id = repo.create_case(Case(title="x"))
    job_id = repo.create_job(Job(case_id=case_id, pcap_path="/tmp/x.pcap"))
    repo.update_job_status(job_id, JobStatus.RUNNING)

    r = client.delete(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 409
    body = r.json()
    assert body["code"] == "case_has_running_job"


def _seed_case_with_analysis(case_id: str) -> str:
    """Create a case with one persisted analysis (production-shape features)."""
    from app.api.deps import get_repo
    from app.database.models import Analysis, Case, CaseStatus, Severity

    repo = get_repo()
    repo.create_case(Case(id=case_id, title="pdf-case", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    analysis = Analysis(
        case_id=case_id,
        pcap_path="x.pcap",
        pcap_hash="ab" * 32,
        packet_count=20,
        features={
            "flows": [{"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 20}],
            "artifacts": {"ips": ["10.0.0.1", "10.0.0.2"], "domains": [], "urls": [], "hashes": [], "ja3": []},
            "beacon_records": [],
        },
    )
    analysis.iocs = repo.extract_iocs(analysis)
    repo.save_analysis(analysis)
    return case_id


@pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="weasyprint unavailable")
def test_report_pdf_generates_on_demand(client, tmp_path, monkeypatch):
    reports_dir = tmp_path / "reports"
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(reports_dir))
    case_id = _seed_case_with_analysis("pdfcase1")

    r = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF")
    assert (reports_dir / f"{case_id}.pdf").exists(), "render must be cached to disk"

    # Second hit must serve the cached file — prove it by making any re-render explode.
    from app.reports.pdf_generator import PDFReportGenerator

    def _must_not_render(self, **kwargs):
        raise RuntimeError("must not re-render")

    monkeypatch.setattr(PDFReportGenerator, "generate", _must_not_render)
    r2 = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r2.status_code == 200


def test_report_pdf_404_when_no_analysis(client, tmp_path, monkeypatch):
    """A case with zero persisted analyses has nothing to render."""
    from app.api.deps import get_repo
    from app.database.models import Case, CaseStatus, Severity

    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    get_repo().create_case(Case(id="pdfcase2", title="empty", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))

    r = client.get("/api/v1/cases/pdfcase2/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 404
    assert r.json()["code"] == "report_no_analysis"


@pytest.mark.parametrize("aware", [False, True])
def test_report_cache_uses_utc_for_legacy_and_new_timestamps(client, tmp_path, monkeypatch, aware):
    from datetime import datetime

    from app.api.deps import get_repo
    from app.reports.pdf_generator import PDFReportGenerator

    case_id = _seed_case_with_analysis("pdf-timezone")
    repo = get_repo()
    analysis = repo.get_case(case_id).analyses[0]
    analysis.analyzed_at = datetime(2026, 1, 1, tzinfo=UTC if aware else None)
    repo.save_analysis(analysis)
    reports = tmp_path / "reports"
    reports.mkdir()
    pdf = reports / (case_id + ".pdf")
    pdf.write_bytes(b"%PDF-cached")
    os.utime(pdf, (analysis.sort_timestamp + 1, analysis.sort_timestamp + 1))
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(reports))
    monkeypatch.setattr(PDFReportGenerator, "generate", lambda *a, **kw: pytest.fail("fresh cache rendered again"))
    prior_tz = os.environ.get("TZ")
    try:
        os.environ["TZ"] = "Etc/GMT+10"
        if hasattr(time, "tzset"):
            time.tzset()
        response = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
        assert response.status_code == 200
        assert response.content == b"%PDF-cached"
    finally:
        if prior_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = prior_tz
        if hasattr(time, "tzset"):
            time.tzset()


def test_report_pdf_503_when_renderer_unavailable(client, tmp_path, monkeypatch):
    """An unavailable weasyprint stack degrades to 503 problem+json, never a crash."""
    from app.reports.pdf_generator import PDFReportGenerator

    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda self: False))
    case_id = _seed_case_with_analysis("pdfcase3")

    r = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 503
    assert r.json()["code"] == "pdf_unavailable"


def test_report_pdf_500_when_render_fails(client, tmp_path, monkeypatch):
    """A renderer that produces no document degrades to 500 problem+json, never a crash."""
    from app.reports.pdf_generator import PDFReportGenerator

    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda self: True))
    monkeypatch.setattr(PDFReportGenerator, "generate", lambda self, **kw: None)
    case_id = _seed_case_with_analysis("pdfcase4")

    r = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 500
    assert r.json()["code"] == "pdf_render_failed"


@pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="weasyprint unavailable")
def test_report_pdf_regenerates_when_newer_analysis_lands(client, tmp_path, monkeypatch):
    """A newer analysis on the case must invalidate the cached pdf — no stale threat reports."""
    from app.api.deps import get_repo
    from app.database.models import Analysis

    reports_dir = tmp_path / "reports"
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(reports_dir))
    case_id = _seed_case_with_analysis("pdfcase5")

    r = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 200, r.text
    pdf_file = reports_dir / f"{case_id}.pdf"

    # Age the cache so the incoming analysis is unambiguously newer than the file mtime.
    aged = time.time() - 3600
    os.utime(pdf_file, (aged, aged))

    # A second analysis lands on the same case (UI "add analysis to case" flow).
    repo = get_repo()
    second = Analysis(
        case_id=case_id,
        pcap_path="y.pcap",
        pcap_hash="cd" * 32,
        packet_count=40,
        features={
            "flows": [{"src": "10.0.0.3", "dst": "10.0.0.4", "proto": "TCP", "count": 40}],
            "artifacts": {"ips": ["10.0.0.3", "10.0.0.4"], "domains": [], "urls": [], "hashes": [], "ja3": []},
            "beacon_records": [],
        },
    )
    second.iocs = repo.extract_iocs(second)
    repo.save_analysis(second)

    r2 = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r2.status_code == 200, r2.text
    assert pdf_file.stat().st_mtime > aged, "stale cache must be regenerated when a newer analysis exists"


def test_report_pdf_tolerates_malformed_beacon_records(client, tmp_path, monkeypatch):
    """Corrupt persisted beacon_records degrade to no beacon table — never a route crash."""
    from app.api.deps import get_repo
    from app.database.models import Analysis, Case, CaseStatus, Severity
    from app.reports.pdf_generator import PDFReportGenerator

    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    captured: dict = {}

    def _fake_generate(self, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(content=b"%PDF-1.4 fake")

    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda self: True))
    monkeypatch.setattr(PDFReportGenerator, "generate", _fake_generate)

    repo = get_repo()
    repo.create_case(Case(id="pdfcase6", title="pdf-case", status=CaseStatus.IN_PROGRESS, severity=Severity.LOW))
    analysis = Analysis(
        case_id="pdfcase6",
        pcap_path="x.pcap",
        pcap_hash="ab" * 32,
        packet_count=20,
        features={
            "flows": [],
            "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": []},
            "beacon_records": 17,  # corrupt: not a list of records
        },
    )
    repo.save_analysis(analysis)

    r = client.get("/api/v1/cases/pdfcase6/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 200, r.text
    assert captured["beacon_df"] is None


def test_report_pdf_uses_saved_findings_and_legacy_beacon_fallback(client, tmp_path, monkeypatch):
    from app.api.deps import get_repo
    from app.database.models import Analysis, Case
    from app.pipeline.geoip import GeoIP
    from app.reports.pdf_generator import PDFReportGenerator

    repo = get_repo()
    repo.create_case(Case(id="saved-report", title="saved findings"))
    repo.save_analysis(
        Analysis(
            case_id="saved-report",
            pcap_path="capture.pcap",
            features={"flows": [], "artifacts": {"ips": ["8.8.8.8"]}},
            session_artifacts={"beacon_records": [{"src": "10.0.0.1", "dst": "8.8.8.8", "score": 0.9}]},
            correlations=[{"indicator": "8.8.8.8", "verdict": "high", "signals": [{"name": "beacon_score"}]}],
            attack_timeline=[{"event_type": "c2_beacon", "timestamp": "2026-01-01T00:00:00+00:00"}],
        )
    )
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    cached = reports_dir / "saved-report.pdf"
    cached.write_bytes(b"%PDF-old-without-findings")
    future = time.time() + 3600
    os.utime(cached, (future, future))
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(reports_dir))
    monkeypatch.setattr(
        GeoIP,
        "lookup",
        lambda ip: {"ip": ip, "country": "Testland", "city": "Test City", "lat": 1.0, "lon": 2.0},
    )
    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda self: True))
    captured = {}

    def fake_generate(self, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(content=b"%PDF-1.4 fake")

    monkeypatch.setattr(PDFReportGenerator, "generate", fake_generate)
    response = client.get("/api/v1/cases/saved-report/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert response.status_code == 200
    assert response.content == b"%PDF-1.4 fake"
    assert captured["beacon_df"].iloc[0]["dst"] == "8.8.8.8"
    assert captured["correlations"][0]["signals"][0]["name"] == "beacon_score"
    assert captured["attack_timeline"][0]["event_type"] == "c2_beacon"
    assert captured["geoip_data"][0]["country"] == "Testland"
    html = PDFReportGenerator()._build_html(
        report_md="",
        features=captured["features"],
        osint=None,
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        case_info=None,
        beacon_df=captured["beacon_df"],
        correlations=captured["correlations"],
        geoip_data=None,
        attack_timeline=None,
    )
    assert 'id="beacons"' in html and "8.8.8.8" in html
    assert 'id="correlations"' in html and "beacon_score" in html

    monkeypatch.setattr(PDFReportGenerator, "generate", lambda self, **kwargs: pytest.fail("re-rendered fresh report"))
    assert (
        client.get("/api/v1/cases/saved-report/report.pdf", headers={"Authorization": "Bearer MAIN"}).content
        == b"%PDF-1.4 fake"
    )

    updated = repo.get_case("saved-report").analyses[0]
    updated.features = {"flows": [], "artifacts": {"ips": []}}
    updated.session_artifacts = {"beacon_records": []}
    updated.correlations = []
    updated.attack_timeline = []
    repo.save_analysis(updated)
    monkeypatch.setattr(PDFReportGenerator, "generate", lambda self, **kwargs: SimpleNamespace(content=b"%PDF-cleared"))
    assert (
        client.get("/api/v1/cases/saved-report/report.pdf", headers={"Authorization": "Bearer MAIN"}).content
        == b"%PDF-cleared"
    )
    assert not (reports_dir / "saved-report.pdf.findings").exists()


def test_report_pdf_selects_200_public_ips_after_private_prefix(client, tmp_path, monkeypatch):
    from app.api.deps import get_repo
    from app.api.routers.cases import _findings_cache_key
    from app.database.models import Analysis, Case
    from app.pipeline.geoip import GeoIP
    from app.reports.pdf_generator import PDFReportGenerator

    private_ips = [f"10.0.0.{number}" for number in range(1, 201)]
    public_ips = [f"8.8.0.{number}" for number in range(1, 202)]
    repo = get_repo()
    repo.create_case(Case(id="private-first", title="Private first"))
    repo.save_analysis(
        Analysis(
            case_id="private-first",
            pcap_path="capture.pcap",
            features={"flows": [], "artifacts": {"ips": private_ips + public_ips}},
        )
    )
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    cached = reports_dir / "private-first.pdf"
    cached.write_bytes(b"%PDF-old-without-geo")
    future = time.time() + 3600
    os.utime(cached, (future, future))
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(reports_dir))
    looked_up: list[str] = []

    def fake_lookup(ip):
        looked_up.append(ip)
        return {"ip": ip, "country": "Testland", "city": "Test City", "lat": 1.0, "lon": 2.0}

    monkeypatch.setattr(GeoIP, "lookup", fake_lookup)
    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda self: True))
    captured = {}

    def fake_generate(self, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(content=b"%PDF-new-with-geo")

    monkeypatch.setattr(PDFReportGenerator, "generate", fake_generate)

    response = client.get("/api/v1/cases/private-first/report.pdf", headers={"Authorization": "Bearer MAIN"})

    assert response.status_code == 200
    assert response.content == b"%PDF-new-with-geo"
    assert looked_up == public_ips[:200]
    assert [location["ip"] for location in captured["geoip_data"]] == public_ips[:200]
    saved = repo.get_case("private-first").analyses[0]
    key = _findings_cache_key(saved)
    assert key == (reports_dir / "private-first.pdf.findings").read_text()
    saved.features["artifacts"]["ips"][-1] = "9.9.9.9"
    assert _findings_cache_key(saved) == key


def test_delete_case_removes_files(client, tmp_path, monkeypatch):
    """DELETE must clean up the uploaded pcap, cached pdf, and per-run zeek/carve dirs."""
    # Run from an empty cwd so a developer checkout's real ./data is never treated as the legacy data root.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("app.services.paths._PROJECT_DATA", tmp_path / "no-legacy-data")
    uploads = pathlib.Path(os.environ["PCAP_HUNTER_API_UPLOADS_DIR"])
    reports = tmp_path / "reports"
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(reports))
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    zeek_base = tmp_path / "zeek"
    carve_base = tmp_path / "carved"

    case_id = _seed_case_with_analysis("delfiles1")

    uploads.mkdir(parents=True, exist_ok=True)
    reports.mkdir(parents=True, exist_ok=True)
    (uploads / f"{case_id}.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    (uploads / f"{case_id}_1.pcap").write_bytes(b"pcap")
    (uploads / f"{case_id}_2.pcapng").write_bytes(b"pcapng")
    (uploads / f"{case_id}2_1.pcap").write_bytes(b"neighbor")
    (uploads / f"{case_id}_not-a-number.pcap").write_bytes(b"unrelated")
    (reports / f"{case_id}.pdf").write_bytes(b"%PDF-fake")
    (reports / f"{case_id}.pdf.findings").write_text("old marker")
    # Selected-analysis report caches for this case, and one for another case that must survive.
    from app.api.routers.cases import _selected_report_prefix

    selected = reports / f"{_selected_report_prefix(case_id)}{'a' * 64}.pdf"
    selected.write_bytes(b"%PDF-selected")
    selected.with_name(selected.name + ".findings").write_text("marker")
    other_selected = reports / f"{_selected_report_prefix('othercase')}{'b' * 64}.pdf"
    other_selected.write_bytes(b"%PDF-other")
    # Per-run output dirs as the pipeline runner creates them: <sanitized-case>_<uuid8>
    (zeek_base / f"{case_id}_deadbeef").mkdir(parents=True)
    (zeek_base / f"{case_id}_deadbeef" / "conn.log").write_text("zeek log")
    (carve_base / f"{case_id}_deadbeef").mkdir(parents=True)
    (carve_base / f"{case_id}_not-a-run").mkdir(parents=True)
    # Another case's run dir must survive the cleanup glob.
    (zeek_base / "othercase_cafe0001").mkdir(parents=True)
    # A dir that shares the case_id as a prefix but WITHOUT the underscore separator
    # must also survive (guards against an over-greedy glob missing the "_" anchor).
    (zeek_base / f"{case_id}x_cafe0001").mkdir(parents=True)

    r = client.delete(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 204
    assert not (uploads / f"{case_id}.pcap").exists()
    assert not (uploads / f"{case_id}_1.pcap").exists()
    assert not (uploads / f"{case_id}_2.pcapng").exists()
    assert (uploads / f"{case_id}2_1.pcap").exists()
    assert (uploads / f"{case_id}_not-a-number.pcap").exists()
    assert not (reports / f"{case_id}.pdf").exists()
    assert not (reports / f"{case_id}.pdf.findings").exists()
    assert not selected.exists()
    assert not selected.with_name(selected.name + ".findings").exists()
    assert other_selected.exists()
    assert not (zeek_base / f"{case_id}_deadbeef").exists()
    assert not (carve_base / f"{case_id}_deadbeef").exists()
    assert (carve_base / f"{case_id}_not-a-run").exists()
    assert (zeek_base / "othercase_cafe0001").exists()
    assert (zeek_base / f"{case_id}x_cafe0001").exists(), "over-greedy glob must not delete dirs with extended prefix"


def test_delete_case_succeeds_when_no_artifacts_exist(client, tmp_path, monkeypatch):
    """File cleanup is best-effort: missing artifacts must never break the 204."""
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports-nonexistent"))
    case_id = _seed_case_with_analysis("delfiles2")

    r = client.delete(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 204

    from app.api.deps import get_repo

    assert get_repo().get_case(case_id) is None


def test_delete_case_404_when_concurrent_delete_wins(client):
    case_id = _seed_case_with_analysis("delrace1")
    url = f"/api/v1/cases/{case_id}"
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: client.delete(url, headers={"Authorization": "Bearer MAIN"}), range(2)))
    assert sorted(r.status_code for r in responses) == [204, 404]


def test_delete_case_500_and_no_file_removal_when_db_delete_fails(client, tmp_path, monkeypatch):
    """When repo.delete_case returns False (DB failure), the route must return 500
    and must NOT destroy the analyst's evidence files."""
    from app.database.repository import CaseRepository

    uploads = pathlib.Path(os.environ["PCAP_HUNTER_API_UPLOADS_DIR"])
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))

    case_id = _seed_case_with_analysis("delfail1")

    uploads.mkdir(parents=True, exist_ok=True)
    pcap_file = uploads / f"{case_id}.pcap"
    pcap_file.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    # Make the DB delete silently fail (e.g. locked DB → repository returns False).
    def fail_delete(self, cid, *, retire_inputs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(CaseRepository, "delete_idle_case", fail_delete)

    r = client.delete(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 500
    body = r.json()
    assert body["code"] == "case_delete_failed"
    # Evidence files must be untouched — the analyst's pcap must still exist.
    assert pcap_file.exists(), "pcap must not be deleted when the DB delete fails"


def test_api_reports_dir_env_takes_precedence(client, tmp_path, monkeypatch):
    """PCAP_HUNTER_API_REPORTS_DIR must take precedence over the legacy PCAP_HUNTER_REPORTS_DIR.
    Pre-place a fake PDF in the API-prefixed dir; the route must serve it.
    The legacy dir must remain untouched."""
    api_reports = tmp_path / "api_reports"
    legacy_reports = tmp_path / "legacy_reports"
    api_reports.mkdir()
    legacy_reports.mkdir()

    monkeypatch.setenv("PCAP_HUNTER_API_REPORTS_DIR", str(api_reports))
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(legacy_reports))

    case_id = _seed_case_with_analysis("rptenv1")

    # Pre-place a fake (but valid-looking) cached PDF in the API-prefixed dir.
    # The route checks cache_fresh against analysis mtime; writing the file *after*
    # seeding the analysis means mtime(file) >= analyzed_at, so it serves the cache.
    fake_pdf = api_reports / f"{case_id}.pdf"
    fake_pdf.write_bytes(b"%PDF-1.4 fake-for-env-test")

    r = client.get(f"/api/v1/cases/{case_id}/report.pdf", headers={"Authorization": "Bearer MAIN"})
    assert r.status_code == 200
    assert r.content.startswith(b"%PDF")

    # The legacy dir must be untouched — no PDF landed there.
    assert not (legacy_reports / f"{case_id}.pdf").exists(), (
        "PCAP_HUNTER_REPORTS_DIR must be ignored when PCAP_HUNTER_API_REPORTS_DIR is set"
    )


def test_running_sibling_preserves_queued_job(client):
    from app.api.deps import get_repo
    from app.database.models import Case, Job, JobStatus

    repo = get_repo()
    case = repo.create_case(Case(title="Two captures"))
    queued = repo.create_job(Job(case_id=case, pcap_path="first.pcap"))
    running = repo.create_job(Job(case_id=case, pcap_path="second.pcap"))
    repo.update_job_status(running, JobStatus.RUNNING)
    assert client.delete(f"/api/v1/cases/{case}", headers={"Authorization": "Bearer MAIN"}).status_code == 409
    assert repo.get_job(queued).status == JobStatus.QUEUED


def test_committed_delete_cleans_standard_artifacts_while_agent_input_is_pending(client, tmp_path, monkeypatch):
    from app.api.deps import get_repo

    case_id = _seed_case_with_analysis("pending-input")
    reports = tmp_path / "reports"
    reports.mkdir()
    report = reports / (case_id + ".pdf")
    report.write_bytes(b"%PDF-test")
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(reports))
    monkeypatch.setattr("app.api.routers.cases.retire_case_inputs", lambda repo, cid: (0, {"j_000000000000000a"}))
    response = client.delete("/api/v1/cases/" + case_id, headers={"Authorization": "Bearer MAIN"})
    assert response.status_code == 503 and response.headers["Retry-After"] == "5"
    assert get_repo().get_case(case_id) is None and not report.exists()
