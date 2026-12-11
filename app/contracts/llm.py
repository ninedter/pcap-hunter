"""Validated, evidence-bound LLM report contracts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ModelClaim(_StrictModel):
    statement: str = Field(min_length=1, max_length=2000)
    severity: Literal["low", "medium", "high", "critical"]
    confidence: Literal["low", "medium", "high"]
    evidence_ids: list[str] = Field(min_length=1, max_length=20)
    techniques: list[str] = Field(max_length=20)


class ModelCitedReport(_StrictModel):
    summary: str = Field(min_length=1, max_length=4000)
    claims: list[ModelClaim] = Field(max_length=40)


class Citation(_StrictModel):
    id: str
    type: str
    value: str
    investigate_url: str


class ResolvedClaim(ModelClaim):
    evidence: list[Citation]


class CitedReport(_StrictModel):
    schema_version: Literal[1] = 1
    outcome: Literal["resolved", "insufficient_evidence", "fallback"]
    summary: str
    claims: list[ResolvedClaim]
    snapshot_id: str
    prompted_evidence_count: int
    dropped_claims: int = 0


@dataclass(frozen=True)
class NarrativeText:
    """Wording resolve_claims writes around the model's claims, in the report language."""

    heading: str = "Model-generated claims linked to saved evidence."
    citation: str = " (Evidence IDs: {ids})"
    insufficient: str = "Insufficient evidence to support model claims. Review the saved deterministic findings."


ENGLISH_NARRATIVE = NarrativeText()


def resolve_claims(
    response: ModelCitedReport,
    records: list[dict],
    snapshot_id: str,
    *,
    allowed_techniques: set[str] | None = None,
    text: NarrativeText = ENGLISH_NARRATIVE,
) -> CitedReport:
    """Keep claims only when every citation names evidence supplied to the model."""
    by_id = {row["id"]: row for row in records if isinstance(row.get("id"), str)}
    claims = []
    dropped = 0
    for claim in response.claims:
        ids = list(dict.fromkeys(claim.evidence_ids))
        if not ids or any(record_id not in by_id for record_id in ids):
            dropped += 1
            continue
        techniques = [item for item in claim.techniques if item in (allowed_techniques or set())]
        citations = [
            Citation(
                id=record_id,
                type=str(by_id[record_id].get("type", "evidence")),
                value=str(by_id[record_id].get("value", "")),
                investigate_url=str(by_id[record_id].get("investigate_url", "")),
            )
            for record_id in ids
        ]
        claims.append(
            ResolvedClaim(
                **(claim.model_dump() | {"evidence_ids": ids, "techniques": techniques, "evidence": citations})
            )
        )
    if not claims:
        return CitedReport(
            outcome="insufficient_evidence",
            summary=text.insufficient,
            claims=[],
            snapshot_id=snapshot_id,
            prompted_evidence_count=len(records),
            dropped_claims=dropped,
        )
    narrative = [text.heading]
    for claim in claims:
        statement = " ".join(claim.statement.split())
        citation = text.citation.format(ids=", ".join(claim.evidence_ids))
        narrative.append(f"- {statement}{citation}")
    summary = "\n\n".join(narrative)
    return CitedReport(
        outcome="resolved",
        summary=summary,
        claims=claims,
        snapshot_id=snapshot_id,
        prompted_evidence_count=len(records),
        dropped_claims=dropped,
    )
