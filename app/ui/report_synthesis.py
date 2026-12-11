"""Keep legacy Streamlit report drafts separate from persisted cited reports."""

from __future__ import annotations

from typing import Any

from app.agents.evidence import EvidenceService
from app.database.repository import CaseRepository
from app.llm import providers
from app.services.analysis import update_analysis_report


def synthesize_session_report(
    provider: str,
    *,
    analysis_id: str | None,
    repo: CaseRepository | None,
    context: dict[str, Any],
    **options: Any,
) -> tuple[str | None, str | None]:
    """Return the saved narrative and a separate in-memory preview.

    Args:
        provider: Configured LLM provider.
        analysis_id: Saved analysis to cite, if the run has one.
        repo: The active case repository, when available.
        context: Live capture context for an unsaved preview.
        **options: Provider settings shared by both synthesis paths.

    Returns:
        The saved narrative for a saved analysis, or a preview for an unsaved run.
    """
    if not analysis_id:
        preview = providers.synthesize_report(provider, context=context, **options)
        return None, preview

    repo = repo if repo is not None else CaseRepository()
    analysis = repo.get_analysis(analysis_id)
    if analysis is None:
        raise ValueError("The saved analysis could not be found.")
    page = EvidenceService(repo).query(
        analysis, "llm-report", limit=providers.CITED_MAX_RECORDS, order_by_severity=True
    )
    report = providers.synthesize_cited_report(
        provider,
        context={
            "packet_count": analysis.packet_count,
            "features": analysis.features,
            "capture_metrics": analysis.capture_metrics,
            "attack_mapping": analysis.attack_mapping,
        },
        evidence_records=page["items"],
        snapshot_id=page["snapshot_id"],
        **options,
    )
    artifacts = analysis.session_artifacts or {}
    stages = list(artifacts.get("pipeline_stages") or [])
    if "llm" not in stages:
        stages.append("llm")
    update_analysis_report(
        analysis,
        repo=repo,
        narrative=report.summary,
        stages=stages,
        warnings=list(artifacts.get("pipeline_warnings") or []),
        cited_report=report,
    )
    return report.summary, None
