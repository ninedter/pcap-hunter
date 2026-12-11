"""Stable, versioned deterministic findings and their evidence references."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from app.contracts.blobs import UnsupportedBlobVersion

FINDING_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class EvidenceRef:
    """A source record or packet interval supporting a finding."""

    source: str
    uid: str | None = None
    frames: list[int] = field(default_factory=list)
    t0: float | None = None
    t1: float | None = None
    src: str | None = None
    dst: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> EvidenceRef:
        if not isinstance(value, dict) or not isinstance(value.get("source"), str):
            raise ValueError("Invalid finding evidence reference")
        frames = value.get("frames", [])
        if not isinstance(frames, list) or any(type(frame) is not int or frame < 1 for frame in frames):
            raise ValueError("Invalid finding evidence frames")
        return cls(
            source=value["source"],
            uid=value.get("uid"),
            frames=frames,
            t0=value.get("t0"),
            t1=value.get("t1"),
            src=value.get("src"),
            dst=value.get("dst"),
        )


def finding_id(detector: str, key: dict[str, Any]) -> str:
    """Content ID of the finding a detector reports for an observation key.

    Consumers that hold the same stage row (the attack timeline) use it to find
    the detector's verdict without re-deriving it.
    """
    canonical = json.dumps([detector, key], sort_keys=True, separators=(",", ":"), allow_nan=False)
    return f"f_{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:24]}"


@dataclass(frozen=True)
class Finding:
    """One detector verdict; display text and detector version do not alter its ID."""

    id: str
    detector: str
    detector_version: str
    category: str
    severity: str
    confidence: float
    title: str
    summary: str
    entities: dict[str, list[str]]
    evidence_refs: list[EvidenceRef] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    suppressed: bool = False
    suppression_reason: str | None = None
    evidence_sampled: bool = False

    @classmethod
    def create(
        cls,
        *,
        detector: str,
        detector_version: str,
        key: dict[str, Any],
        category: str,
        severity: str,
        confidence: float,
        title: str,
        summary: str,
        entities: dict[str, list[str]],
        evidence_refs: list[EvidenceRef] | None = None,
        evidence_sampled: bool = False,
        mitre_techniques: list[str] | None = None,
    ) -> Finding:
        """Build a content ID from the detector and immutable observation key."""
        if not detector or not key:
            raise ValueError("Finding detector and key are required")
        if severity not in {"low", "medium", "high", "critical"}:
            raise ValueError("Invalid finding severity")
        if not 0 <= confidence <= 1:
            raise ValueError("Finding confidence must be between 0 and 1")
        return cls(
            id=finding_id(detector, key),
            detector=detector,
            detector_version=detector_version,
            category=category,
            severity=severity,
            confidence=float(confidence),
            title=title,
            summary=summary,
            entities=entities,
            evidence_refs=evidence_refs or [],
            evidence_sampled=evidence_sampled,
            mitre_techniques=mitre_techniques or [],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": FINDING_SCHEMA_VERSION,
            "id": self.id,
            "detector": self.detector,
            "detector_version": self.detector_version,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "title": self.title,
            "summary": self.summary,
            "entities": self.entities,
            "evidence_refs": [ref.to_dict() for ref in self.evidence_refs],
            "evidence_sampled": self.evidence_sampled,
            "mitre_techniques": self.mitre_techniques,
            "suppressed": self.suppressed,
            "suppression_reason": self.suppression_reason,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Finding:
        """Upgrade an unversioned finding after the bounded blob codec decodes it."""
        if not isinstance(value, dict):
            raise ValueError("Invalid finding payload")
        version = value.get("schema_version", 0)
        if version not in {0, FINDING_SCHEMA_VERSION}:
            raise UnsupportedBlobVersion(f"Unsupported finding version {version}")
        return cls(
            id=str(value["id"]),
            detector=str(value["detector"]),
            detector_version=str(value.get("detector_version", "0")),
            category=str(value["category"]),
            severity=str(value["severity"]),
            confidence=float(value["confidence"]),
            title=str(value["title"]),
            summary=str(value["summary"]),
            entities={str(k): [str(item) for item in items] for k, items in value.get("entities", {}).items()},
            evidence_refs=[EvidenceRef.from_dict(item) for item in value.get("evidence_refs", [])],
            evidence_sampled=value.get("evidence_sampled") is True,
            mitre_techniques=[str(item) for item in value.get("mitre_techniques", [])],
            suppressed=bool(value.get("suppressed", False)),
            suppression_reason=value.get("suppression_reason"),
        )
