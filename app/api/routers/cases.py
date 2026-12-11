"""GET /api/v1/cases/{id}, DELETE, /report.pdf"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import pathlib
import re
import shutil
import sqlite3
import tempfile
from itertools import islice

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response

from app.agents.spool import quarantine_inputs, retire_case_inputs
from app.analysis.narrator import displayed_attack_timeline
from app.api.deps import get_repo, require_full_scope
from app.database.case_store import CaseHasRunningJob
from app.services.paths import DataPaths

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/cases", tags=["ingress"])


def _reports_dir() -> pathlib.Path:
    return DataPaths.resolve().reports


def case_payload(case) -> dict:
    """A case as the case APIs show it: each analysis's attack timeline as displayed.

    Events show their finding's severity (``displayed_attack_timeline``); the stored
    timeline is not changed.
    """
    payload = case.to_dict()
    for analysis, shown in zip(case.analyses, payload["analyses"], strict=True):
        shown["attack_timeline"] = displayed_attack_timeline(analysis)
    return payload


@router.get("/{case_id}")
def get_case(case_id: str, _scope=Depends(require_full_scope), repo=Depends(get_repo)):
    case = repo.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="case_not_found")
    return JSONResponse(content=case_payload(case))


@router.get("/{case_id}/report.pdf")
def get_case_report(
    case_id: str, _scope=Depends(require_full_scope), repo=Depends(get_repo), analysis_id: str | None = None
):
    return build_case_report_response(case_id, repo, analysis_id)


def _report_source_timestamp(analysis) -> float:
    """Newest moment the PDF's inputs changed: the analysis itself or its narrative.

    A report-only LLM job rewrites the narrative without touching
    ``analyzed_at``; the repository stamps ``report_updated_at`` when that
    happens, so a PDF rendered before the rewrite is no longer fresh.
    """
    stamp = analysis.sort_timestamp
    updated = getattr(analysis, "report_updated_at", None)
    if updated is not None:
        with contextlib.suppress(OverflowError, OSError, ValueError):
            stamp = max(stamp, updated.timestamp())
    return stamp


def _public_report_ips(analysis) -> list[str]:
    """Select the first 200 public capture IPs for both GeoIP and cache identity."""
    from app.utils.common import is_public_ipv4

    features = analysis.features or {}
    ips = (features.get("artifacts") or {}).get("ips") or []
    return list(islice((ip for ip in ips if isinstance(ip, str) and is_public_ipv4(ip)), 200))


def _findings_cache_key(analysis) -> str | None:
    """Identify report inputs added after the original PDF cache format."""
    features = analysis.features or {}
    beacons = features.get("beacon_records") or (analysis.session_artifacts or {}).get("beacon_records") or []
    cited_report = (analysis.session_artifacts or {}).get("llm_report")
    public_ips = _public_report_ips(analysis)
    if not (
        analysis.findings or beacons or analysis.correlations or analysis.attack_timeline or public_ips or cited_report
    ):
        return None
    payload = {
        "version": 4,
        "findings": [finding.to_dict() for finding in analysis.findings],
        "beacons": beacons,
        "correlations": analysis.correlations,
        # As the report draws it, so a PDF cached with other severities is rendered again.
        "attack_timeline": displayed_attack_timeline(analysis),
        "geo_ips": public_ips,
        "llm_report": cited_report,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _no_analysis_error() -> HTTPException:
    return HTTPException(
        status_code=404,
        detail={
            "code": "report_no_analysis",
            "title": "Not Found",
            "detail": "Case has no persisted analysis to render.",
        },
    )


def _report_inputs(case_id: str, latest) -> dict:
    """Collect the saved analysis inputs that both the PDF and the HTML report render."""
    import pandas as pd

    beacon_records = (
        (latest.features or {}).get("beacon_records") or (latest.session_artifacts or {}).get("beacon_records") or []
    )
    beacon_df = None
    if beacon_records:
        try:
            beacon_df = pd.DataFrame.from_records(beacon_records)
        except Exception as exc:
            logger.warning("Malformed beacon_records for case %s; omitting beacon table: %s", case_id, exc)
    geoip_data = []
    try:
        from app.pipeline.geoip import GeoIP

        for ip in _public_report_ips(latest):
            location = GeoIP.lookup(ip)
            if location:
                geoip_data.append(location)
    except Exception as exc:
        logger.warning("GeoIP lookup for case %s report failed: %s", case_id, exc)
    return {
        "report_md": latest.report or "",
        "cited_report": (latest.session_artifacts or {}).get("llm_report"),
        "findings": latest.findings if latest.detector_versions or latest.findings else None,
        "features": latest.features or {},
        "osint": latest.osint or None,
        "yara_results": latest.yara_results,
        "dns_analysis": latest.dns_analysis,
        "tls_analysis": latest.tls_analysis,
        "beacon_df": beacon_df,
        "correlations": latest.correlations or None,
        "geoip_data": geoip_data or None,
        "attack_timeline": displayed_attack_timeline(latest) or None,
    }


def _report_analysis(case, analysis_id: str | None):
    if analysis_id is None:
        return max(case.analyses, key=lambda a: a.sort_timestamp, default=None)
    for analysis in case.analyses:
        if analysis.id == analysis_id:
            return analysis
    raise HTTPException(status_code=404, detail="analysis_not_found")


def _selected_report_prefix(case_id: str) -> str:
    return "selected-" + hashlib.sha256(case_id.encode()).hexdigest() + "-"


def remove_selected_report_caches(reports_dir: pathlib.Path, case_id: str) -> None:
    """Remove only this case's selected-analysis PDFs and their freshness markers."""
    prefix = _selected_report_prefix(case_id)
    for path in reports_dir.glob(prefix + "*"):
        if re.fullmatch(r"[0-9a-f]{64}\.pdf(?:\.findings)?", path.name[len(prefix) :]):
            path.unlink(missing_ok=True)


def _report_title(repo, case, analysis) -> str:
    capture = repo.capture_display_name(case.id, analysis.pcap_path)
    return " — ".join(filter(None, ("PCAP Analysis Report", case.title, capture)))


def build_case_report_html(case_id: str, repo, analysis_id: str | None = None) -> HTMLResponse:
    """Render the requested analysis report as a standalone HTML page with the PDF's sections."""
    case = repo.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="case_not_found")
    latest = _report_analysis(case, analysis_id)
    if latest is None:
        raise _no_analysis_error()

    from app.reports.pdf_generator import PDFReportGenerator, ReportConfig

    generator = PDFReportGenerator(ReportConfig(title=_report_title(repo, case, latest)))
    try:
        document = generator.render_html_document(**_report_inputs(case_id, latest))
    except Exception:
        logger.exception("HTML report render failed for case %s", case_id)
        raise HTTPException(
            status_code=500,
            detail={
                "code": "report_render_failed",
                "title": "Internal Server Error",
                "detail": "Report render failed.",
            },
        ) from None
    return HTMLResponse(document)


def build_case_report_response(case_id: str, repo, analysis_id: str | None = None) -> FileResponse:
    """Build or return the cached PDF for any trusted local/API caller."""
    case = repo.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="case_not_found")

    latest = _report_analysis(case, analysis_id)
    reports_dir = _reports_dir()
    cache_id = case_id
    if analysis_id is not None:
        cache_id = _selected_report_prefix(case_id) + hashlib.sha256(analysis_id.encode()).hexdigest()
    pdf_path = reports_dir / f"{cache_id}.pdf"
    cache_marker = pdf_path.with_suffix(".pdf.findings")
    cache_fresh = pdf_path.exists() and (latest is None or pdf_path.stat().st_mtime >= _report_source_timestamp(latest))
    findings_key = _findings_cache_key(latest) if latest else None
    if analysis_id is None and latest and len(case.analyses) > 1:
        # The default URL retains its case cache file. Track its actual capture even
        # when an imported analysis predates that file or the newest run is removed.
        findings_key = hashlib.sha256(f"{latest.id}:{findings_key or ''}".encode()).hexdigest()
    if cache_fresh and (findings_key or cache_marker.exists()):
        try:
            cache_fresh = findings_key is not None and cache_marker.read_text(encoding="ascii") == findings_key
        except OSError:
            cache_fresh = False
    if not cache_fresh:
        if latest is None:
            # No analysis to render. A pre-existing cached file (orphaned by
            # analysis deletion) still serves above via cache_fresh.
            raise _no_analysis_error()

        # Lazy import — keeps the weasyprint stack off the API boot path (cold path only).
        from app.reports.pdf_generator import PDFReportGenerator, ReportConfig

        generator = PDFReportGenerator(ReportConfig(title=_report_title(repo, case, latest)))
        if not generator.is_available:
            raise HTTPException(
                status_code=503,
                detail={
                    "code": "pdf_unavailable",
                    "title": "Service Unavailable",
                    "detail": "PDF rendering libraries (weasyprint/pango) are not installed on this host.",
                },
            )
        report = generator.generate(**_report_inputs(case_id, latest))
        if report is None:
            raise HTTPException(
                status_code=500,
                detail={"code": "pdf_render_failed", "title": "Internal Server Error", "detail": "PDF render failed."},
            )
        reports_dir.mkdir(parents=True, exist_ok=True)
        # Atomic publish: write to a temp file then rename into place, so a
        # concurrent reader never sees a torn/truncated pdf.
        fd, tmp_name = tempfile.mkstemp(dir=reports_dir, suffix=".pdf.tmp")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(report.content)
            os.replace(tmp_name, pdf_path)
        except BaseException:
            os.unlink(tmp_name)
            raise
        if findings_key:
            try:
                cache_marker.write_text(findings_key, encoding="ascii")
            except OSError as exc:
                logger.warning("Report cache marker for case %s could not be written: %s", case_id, exc)
        else:
            try:
                cache_marker.unlink(missing_ok=True)
            except OSError as exc:
                logger.warning("Report cache marker for case %s could not be removed: %s", case_id, exc)

    filename = f"case_{case_id}.pdf"
    if analysis_id is not None:
        label = (
            analysis_id
            if re.fullmatch(r"[A-Za-z0-9_-]{1,80}", analysis_id)
            else hashlib.sha256(analysis_id.encode()).hexdigest()
        )
        filename = f"case_{case_id}_{label}.pdf"
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=filename,
    )


@router.delete("/{case_id}", status_code=204)
def delete_case(case_id: str, _scope=Depends(require_full_scope), repo=Depends(get_repo)):
    try:
        deleted = repo.delete_idle_case(case_id, retire_inputs=quarantine_inputs)
    except OSError as exc:
        logger.exception("Unable to retire agent inputs before case deletion")
        raise HTTPException(503, "case_cleanup_pending", headers={"Retry-After": "5"}) from exc
    except CaseHasRunningJob as exc:
        raise HTTPException(409, {"code": "case_has_running_job", "job_id": exc.args[0]}) from exc
    except sqlite3.Error as exc:
        logger.exception("Case deletion failed")
        raise HTTPException(500, {"code": "case_delete_failed", "detail": "Case deletion failed."}) from exc
    retired, pending = retire_case_inputs(repo, case_id)
    if not deleted and not retired and not pending:
        raise HTTPException(404, "case_not_found")

    # Best-effort artifact cleanup: uploaded pcap, cached pdf, per-run output
    # dirs. The DB delete above is the source of truth — file errors must
    # never turn the 204 into a failure.
    try:
        paths = DataPaths.resolve()
        uploads_dir = paths.uploads
        upload_name = re.compile(rf"{re.escape(case_id)}_\d+\.(?:pcap|pcapng)")
        if uploads_dir.is_dir():
            for path in uploads_dir.iterdir():
                if (path.name == f"{case_id}.pcap" or upload_name.fullmatch(path.name)) and (
                    path.is_file() or path.is_symlink()
                ):
                    path.unlink(missing_ok=True)
        (paths.reports / f"{case_id}.pdf").unlink(missing_ok=True)
        (paths.reports / f"{case_id}.pdf.findings").unlink(missing_ok=True)
        if paths.reports.is_dir():
            remove_selected_report_caches(paths.reports, case_id)

        # Only an unchanged case ID maps unambiguously to this run-dir prefix.
        # Sanitized or truncated IDs can collide with another case's prefix.
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", case_id)[:40].lstrip(".")
        if safe and safe == case_id:
            run_name = re.compile(rf"{re.escape(safe)}_[a-f0-9]{{8}}")
            for base in (paths.zeek, paths.carved):
                if base.is_dir():
                    for path in base.iterdir():
                        if run_name.fullmatch(path.name) and path.is_dir() and not path.is_symlink():
                            shutil.rmtree(path, ignore_errors=True)
    except Exception as exc:
        logger.warning("Artifact cleanup after deleting case %s failed: %s", case_id, exc)

    if pending:
        raise HTTPException(503, "case_cleanup_pending", headers={"Retry-After": "5"})
    return Response(status_code=204)
