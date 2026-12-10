"""Finalize one analysis consistently across API, agent, and legacy callers."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import pandas as pd

from app.analysis.correlation import correlate_indicators
from app.analysis.flow_analysis import detect_flow_asymmetry
from app.analysis.narrator import AttackNarrator
from app.analysis.visibility import build_capture_metrics
from app.contracts.perf import attach_perf
from app.database.models import Analysis
from app.detectors.profiles import load_detection_profile
from app.detectors.registry import DetectionContext, run_detectors
from app.pipeline.ja3 import WARNING_JA3_UNAVAILABLE, populate_ja3_artifacts
from app.pipeline.zeek import WARNING_ZEEK_LOG_SCRUB_FAILED, redact_zeek_tables, scrub_password_logs
from app.threat_intel.attack_mapping import ATTACKMapper

if TYPE_CHECKING:
    from app.contracts.analysis import FinalizationInput
    from app.contracts.llm import CitedReport
    from app.database.repository import CaseRepository

logger = logging.getLogger(__name__)

WARNING_CORRELATION_UNAVAILABLE = "correlation_unavailable"
WARNING_TIMELINE_UNAVAILABLE = "attack_timeline_unavailable"
WARNING_ATTACK_MAPPING_UNAVAILABLE = "attack_mapping_unavailable"


def finalize_analysis(
    source: FinalizationInput, *, repo: CaseRepository, complete_job: tuple[str, bytes] | None = None
) -> Analysis:
    """Compute derived evidence, construct an Analysis, and save it atomically.

    Args:
        source: Adapter-normalized pipeline or legacy session data.
        repo: Repository that saves the analysis and its evidence snapshot.
        complete_job: Optional ``(job_id, result_json)`` marked done in the same transaction
            as the analysis (see ``CaseRepository.save_analysis``).

    Returns:
        The saved analysis, including its repository-assigned ID.
    """
    features = dict(source.features or {})
    features.pop("http_exfil_rows", None)  # legacy upload-approval input
    profile = load_detection_profile(source.detection_profile)
    populate_ja3_artifacts(features, source.ja3.records)
    beacons = list(source.beacon_records or [])
    features["beacon_records"] = beacons
    osint = dict(source.osint or {})
    if set(osint) <= {"ips", "domains", "ja3"} and not any(osint.values()):
        # The API worker's skipped stage returns three empty buckets; agent and
        # legacy adapters use {}. Both mean there was no enrichment evidence.
        osint = {}
    warnings = list(source.warnings or [])
    if source.ja3.coverage == "unavailable" and WARNING_JA3_UNAVAILABLE not in warnings:
        warnings.append(WARNING_JA3_UNAVAILABLE)
    flows = features.get("flows") or []
    zeek_log_paths = dict(source.zeek_log_paths or {})
    failed_logs = scrub_password_logs(zeek_log_paths)
    if failed_logs:
        warnings.append(WARNING_ZEEK_LOG_SCRUB_FAILED)
        for name in failed_logs:
            zeek_log_paths.pop(name)
    zeek_tables = redact_zeek_tables(
        {name: table for name, table in (source.zeek_tables or {}).items() if name not in failed_logs}
    )

    asymmetry = []
    try:
        asymmetry = detect_flow_asymmetry(flows, profile=profile) if flows else []
        correlations = [
            result.to_dict()
            for result in correlate_indicators(
                features=features,
                osint=osint,
                beacon_df=pd.DataFrame.from_records(beacons),
                dns_analysis=source.dns_analysis,
                tls_analysis=source.tls_analysis,
                yara_results=source.yara_results,
                asymmetry_results=asymmetry,
            )
        ]
    except Exception:
        logger.exception("Could not finalize correlations for case %s", source.case_id)
        correlations = None
        warnings.append(WARNING_CORRELATION_UNAVAILABLE)

    try:
        mapping = (
            ATTACKMapper()
            .map_analysis(
                features=features,
                dns_analysis=source.dns_analysis or {},
                tls_analysis=source.tls_analysis or {},
                yara_results=source.yara_results or {},
                beacon_results=beacons,
                osint=osint,
            )
            .to_dict()
        )
    except Exception:
        logger.exception("Could not finalize ATT&CK mapping for case %s", source.case_id)
        mapping = None
        warnings.append(WARNING_ATTACK_MAPPING_UNAVAILABLE)

    omitted_by_detector: dict[str, int] = {}
    findings, detector_versions = run_detectors(
        DetectionContext(
            features=features,
            dns=source.dns_analysis,
            tls=source.tls_analysis,
            beacons=beacons,
            yara=source.yara_results,
            osint=osint,
            correlations=correlations,
            asymmetry=asymmetry,
            ja3_records=source.ja3.records,
            profile=profile,
        ),
        warnings=warnings,
        omitted_by_detector=omitted_by_detector,
    )

    # Built after the detectors so a timeline event shows its finding's severity.
    try:
        timeline = [
            event.to_dict()
            for event in AttackNarrator().create_timeline(
                features=features,
                dns_analysis=source.dns_analysis,
                yara_results=source.yara_results,
                beacon_results=beacons,
                tls_analysis=source.tls_analysis,
                findings=findings,
            )
        ]
    except Exception:
        logger.exception("Could not finalize timeline for case %s", source.case_id)
        timeline = None
        warnings.append(WARNING_TIMELINE_UNAVAILABLE)

    metrics = build_capture_metrics(
        {
            "features": features,
            "__total_pkts": source.packet_count,
            "dns_analysis": source.dns_analysis,
            "tls_analysis": source.tls_analysis,
            "zeek_tables": zeek_tables,
            "yara_results": source.yara_results,
            "osint": osint,
            "correlations": correlations,
            "pipeline_warnings": warnings,
        }
    )
    if omitted_by_detector:
        metrics["findings_omitted"] = omitted_by_detector
    provenance = dict(source.provenance) if source.provenance is not None else None
    if provenance is not None and isinstance(provenance.get("egress"), dict):
        metrics["egress"] = provenance["egress"]
    attach_perf(metrics, source.perf)

    if source.ja3.coverage not in {"complete", "not_run", "unavailable"}:
        raise ValueError("invalid JA3 coverage")
    artifacts = {
        "zeek_tables": zeek_tables,
        "zeek_log_paths": zeek_log_paths,
        "carved": list(source.carved_items or []),
        "beacon_records": beacons,
        "ja3_records": list(source.ja3.records),
        "ja3_analysis": dict(source.ja3.summary),
        "ja3_coverage": source.ja3.coverage,
        "detection_profile": profile.name,
        "pipeline_warnings": warnings,
        "pipeline_stages": list(source.stages_run or []),
        "duration_seconds": source.duration_seconds,
        "rdns_map": dict(source.rdns_map or {}),
    }
    if provenance is not None:
        artifacts["evidence_provenance"] = provenance

    kwargs = {}
    if source.analysis_id is not None:
        kwargs["id"] = source.analysis_id
    if source.analyzed_at is not None:
        kwargs["analyzed_at"] = source.analyzed_at
    analysis = Analysis(
        case_id=source.case_id,
        pcap_path=source.pcap_path,
        pcap_hash=source.pcap_hash,
        packet_count=source.packet_count,
        features=features,
        osint=osint,
        report=source.report,
        yara_results=source.yara_results,
        dns_analysis=source.dns_analysis,
        tls_analysis=source.tls_analysis,
        attack_mapping=mapping,
        capture_metrics=metrics,
        correlations=correlations,
        attack_timeline=timeline,
        session_artifacts=artifacts,
        findings=findings,
        detector_versions=detector_versions,
        detection_profile_hash=profile.sha256,
        **kwargs,
    )
    analysis.iocs = repo.extract_iocs(analysis)
    if complete_job is None:
        analysis.id = repo.save_analysis(analysis)
    else:
        analysis.id = repo.save_analysis(analysis, complete_job=complete_job)
    return analysis


def update_analysis_report(
    analysis: Analysis,
    *,
    narrative: str,
    stages: list[str],
    warnings: list[str],
    repo: CaseRepository,
    cited_report: CitedReport | None = None,
) -> Analysis:
    """Save a refreshed narrative without recomputing or replacing capture findings.

    Args:
        analysis: Previously saved analysis.
        narrative: New report text, if generation succeeded.
        stages: Stages completed after report generation.
        warnings: Warnings observed during report generation.
        repo: Repository that applies report freshness and snapshot semantics.
        cited_report: Resolved model claims bound to the saved evidence snapshot.

    Returns:
        The updated analysis object.
    """
    artifacts: dict[str, object] = {"report_stages": list(stages), "report_warnings": list(warnings)}
    if analysis.session_artifacts and "report_egress" in analysis.session_artifacts:
        artifacts["report_egress"] = analysis.session_artifacts["report_egress"]
    if cited_report is not None:
        artifacts["llm_report"] = cited_report.model_dump(mode="json")
    repo.save_analysis_report(analysis, narrative, artifacts)
    return analysis
