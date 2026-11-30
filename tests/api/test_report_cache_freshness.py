"""A report rewritten by the report-only LLM job must invalidate the cached PDF."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.contracts.llm import CitedReport
from app.database.models import Analysis, Case, JobKind
from app.database.repository import CaseRepository


def test_report_cache_uses_resolved_data_root(tmp_path, monkeypatch):
    from app.api.routers.cases import _reports_dir

    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "custom-data"))
    monkeypatch.delenv("PCAP_HUNTER_API_REPORTS_DIR", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_REPORTS_DIR", raising=False)

    assert _reports_dir() == (tmp_path / "custom-data" / "reports").resolve()


def test_case_delete_cleans_artifacts_in_resolved_data_root(client, tmp_path, monkeypatch):
    # Run from an empty cwd so a developer checkout's real ./data is never treated as the legacy data root.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("app.services.paths._PROJECT_DATA", tmp_path / "no-legacy-data")
    from app.api.deps import get_repo

    root = tmp_path / "custom-data"
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(root))
    monkeypatch.delenv("PCAP_HUNTER_API_REPORTS_DIR", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_REPORTS_DIR", raising=False)
    case_id = get_repo().create_case(Case(id="rootcase1", title="custom root"))
    paths = (
        root / "api_uploads" / f"{case_id}.pcap",
        root / "reports" / f"{case_id}.pdf",
        root / "zeek" / f"{case_id}_deadbeef" / "conn.log",
        root / "carved" / f"{case_id}_deadbeef" / "payload.bin",
    )
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"evidence")

    response = client.delete(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})

    assert response.status_code == 204
    assert all(not path.exists() for path in paths)


def test_report_stamp_moves_only_when_the_narrative_changes(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "t.db"))
    repo.create_case(Case(id="c1", title="t"))
    analysis = Analysis(id="a1", case_id="c1", pcap_path="x.pcap", report="first")
    repo.save_analysis(analysis)
    assert repo.get_analysis("a1").report_updated_at is None, "first save: nothing was rewritten"

    repo.save_analysis(repo.get_analysis("a1"))  # same report, e.g. artifacts-only update
    assert repo.get_analysis("a1").report_updated_at is None

    rewritten = repo.get_analysis("a1")
    rewritten.report = "second"
    before = datetime.now(timezone.utc)
    repo.save_analysis(rewritten)
    stamped = repo.get_analysis("a1")
    assert stamped.analyzed_at == analysis.analyzed_at, "analyzed_at alone cannot reveal the rewrite"
    assert stamped.report_updated_at is not None and stamped.report_updated_at >= before
    assert stamped.to_dict()["report_updated_at"] == stamped.report_updated_at.isoformat()

    repo.save_analysis(repo.get_analysis("a1"))  # unchanged again: stamp is kept
    assert repo.get_analysis("a1").report_updated_at == stamped.report_updated_at
    assert repo.get_case("c1").analyses[0].report_updated_at == stamped.report_updated_at


def test_report_column_is_added_to_an_existing_database(tmp_path):
    import sqlite3

    db = tmp_path / "legacy.db"
    repo = CaseRepository(db_path=str(db))
    repo.create_case(Case(id="c1", title="t"))
    repo.save_analysis(Analysis(id="a1", case_id="c1", pcap_path="x.pcap", report="old"))
    conn = sqlite3.connect(db)
    conn.execute("ALTER TABLE analyses DROP COLUMN report_updated_at")
    conn.commit()
    conn.close()

    repo = CaseRepository(db_path=str(db))
    loaded = repo.get_analysis("a1")
    assert (loaded.report, loaded.report_updated_at) == ("old", None)
    loaded.report = "new"
    repo.save_analysis(loaded)
    assert repo.get_analysis("a1").report_updated_at is not None


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.delenv("PCAP_HUNTER_API_REPORTS_DIR", raising=False)
    from app.api.deps import get_queue, get_repo, get_settings

    for getter in (get_settings, get_repo, get_queue):
        getter.cache_clear()
    from app.api.app import create_app

    yield TestClient(create_app())
    for getter in (get_settings, get_repo, get_queue):
        getter.cache_clear()


def test_report_only_llm_job_invalidates_the_cached_pdf(client, tmp_path, monkeypatch):
    """End to end through the real report-only job: stale PDF is re-rendered, then cached again."""
    import json

    import app.api.queue as queue_mod
    from app.api.deps import get_repo
    from app.database.models import Job, JobStatus
    from app.llm import providers as llm_providers
    from app.reports.pdf_generator import PDFReportGenerator

    repo = get_repo()
    repo.create_case(Case(id="pdfllm", title="t"))
    analysis_id = repo.save_analysis(
        Analysis(
            case_id="pdfllm",
            pcap_path="x.pcap",
            report="old narrative",
            features={"flows": [], "artifacts": {"ips": [], "domains": []}},
        )
    )
    analysis = repo.get_analysis(analysis_id)

    rendered: list[str] = []

    def fake_generate(self, report_md="", **kwargs):
        rendered.append(report_md)
        return SimpleNamespace(content=b"%PDF-" + report_md.encode())

    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda self: True))
    monkeypatch.setattr(PDFReportGenerator, "generate", fake_generate)
    url = "/api/v1/cases/pdfllm/report.pdf"
    auth = {"Authorization": "Bearer MAIN"}

    assert client.get(url, headers=auth).content == b"%PDF-old narrative"
    assert client.get(url, headers=auth).content == b"%PDF-old narrative"
    assert rendered == ["old narrative"], "second request served from cache"
    pdf = tmp_path / "reports" / "pdfllm.pdf"
    assert pdf.stat().st_mtime >= analysis.sort_timestamp, "fresh by the analyzed_at rule alone"

    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("lmstudio", "http://localhost:1234/v1", "", "m", "en", 32000, False, "api_key"),
    )
    monkeypatch.setattr(
        llm_providers,
        "synthesize_cited_report",
        lambda *a, **kw: CitedReport(
            outcome="fallback",
            summary="new narrative",
            claims=[],
            snapshot_id=kw["snapshot_id"],
            prompted_evidence_count=0,
        ),
    )
    options = {"_job_type": "llm_report", "_analysis_id": analysis_id, "llm_enabled": True}
    job_id = repo.create_job(
        Job(case_id="pdfllm", pcap_path="x.pcap", options_json=json.dumps(options), kind=JobKind.LLM_REPORT)
    )
    queue_mod._worker_run(job_id, str(repo._db_path), "x.pcap", options)
    assert repo.get_job(job_id).status == JobStatus.DONE
    assert repo.get_analysis(analysis_id).analyzed_at == analysis.analyzed_at

    assert client.get(url, headers=auth).content == b"%PDF-new narrative"
    assert client.get(url, headers=auth).content == b"%PDF-new narrative"
    assert rendered == ["old narrative", "new narrative"], "re-rendered once, then cached again"


def test_cited_claim_change_refreshes_pdf_with_same_summary(client, monkeypatch):
    from app.api.deps import get_repo
    from app.contracts.llm import Citation, CitedReport, ResolvedClaim
    from app.reports.pdf_generator import PDFReportGenerator
    from app.services.analysis import update_analysis_report

    repo = get_repo()
    case_id = repo.create_case(Case(title="citation cache"))
    analysis_id = repo.save_analysis(Analysis(case_id=case_id, pcap_path="x.pcap", report="same summary"))
    rendered = []

    def fake_generate(self, report_md="", **kwargs):
        rendered.append(kwargs.get("cited_report"))
        return SimpleNamespace(content=b"%PDF-" + str(len(rendered)).encode())

    monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda self: True))
    monkeypatch.setattr(PDFReportGenerator, "generate", fake_generate)
    auth = {"Authorization": "Bearer MAIN"}
    url = f"/api/v1/cases/{case_id}/report.pdf"
    assert client.get(url, headers=auth).content == b"%PDF-1"
    claim = ResolvedClaim(
        statement="An indicator was observed.",
        severity="medium",
        confidence="high",
        evidence_ids=["record-id"],
        techniques=[],
        evidence=[Citation(id="record-id", type="ip", value="198.51.100.7", investigate_url="/investigate")],
    )
    cited = CitedReport(
        outcome="resolved", summary="same summary", claims=[claim], snapshot_id="snapshot", prompted_evidence_count=1
    )
    update_analysis_report(
        repo.get_analysis(analysis_id),
        narrative="same summary",
        stages=["llm"],
        warnings=[],
        cited_report=cited,
        repo=repo,
    )

    assert client.get(url, headers=auth).content == b"%PDF-2"
    assert rendered[-1]["claims"][0]["evidence_ids"] == ["record-id"]


def test_full_scope_recovery_hint_points_at_real_v3_controls():
    from app.api.routers.admin import _LOCKOUT_WARNING
    from app.api.settings import FULL_SCOPE_RECOVERY_HINT

    assert "PCAP_HUNTER_API_KEY" in FULL_SCOPE_RECOVERY_HINT
    assert "POST /api/v1/admin/keys" in FULL_SCOPE_RECOVERY_HINT
    assert "Streamlit" not in FULL_SCOPE_RECOVERY_HINT
    assert FULL_SCOPE_RECOVERY_HINT in _LOCKOUT_WARNING
