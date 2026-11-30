"""Stable evidence references shared by findings and packet lineage.

The registry package owns finding identity. This module currently carries only
``EvidenceRef`` so lineage can attach the same six fields. If the registry file
lands in a merge, keep that ``Finding`` type and leave this class beside it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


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
        frames = value.get("frames") or []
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
