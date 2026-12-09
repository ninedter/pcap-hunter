"""Link existing findings using positive packet evidence from one saved analysis."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import combinations, product
from typing import NamedTuple

from app.contracts.findings import Finding

MAX_LINKS = 256
MAX_PAIR_CHECKS = 16_384
MAX_DISPLAY_FRAMES = 128
MAX_INSTANCE_SUPPORTS = 2048  # Finding/instance memberships returned in the workbench breakdown.
MAX_CITED_FRAMES = 500_000  # Bound additional indexes built from the saved detector references.


class _Instance(NamedTuple):
    section: int
    interface: int
    pid: int
    start_time: str

    def key(self) -> str:
        return hashlib.sha256(json.dumps(self, separators=(",", ":")).encode()).hexdigest()[:32]


def process_instance(row: dict) -> _Instance | None:
    if row.get("role") != "native":
        return None
    section, interface, pid, start = (row.get(key) for key in ("section", "interface", "pid", "start_time"))
    if not all(type(i) is int and i >= 0 for i in (section, interface, pid)) or not pid:
        return None
    if not isinstance(start, str):
        return None
    try:
        timestamp = datetime.fromisoformat(start)
    except ValueError:
        return None
    if timestamp.tzinfo is None or timestamp <= datetime(1970, 1, 1, tzinfo=UTC):
        return None
    # Retain the reader's original nanosecond precision in the identity.
    return _Instance(section, interface, pid, start)


@dataclass
class _Frame:
    candidates: set[_Instance] = field(default_factory=set)
    rows: int = 0
    single: bool = False
    multiple: bool = False


@dataclass
class _Index:
    frames: dict[int, _Frame] = field(default_factory=lambda: defaultdict(_Frame))
    names: dict[_Instance, set[str]] = field(default_factory=lambda: defaultdict(set))
    sampled: set[_Instance] = field(default_factory=set)
    legacy_observations: bool = False


def _index_frames(features: dict) -> _Index:
    index = _Index()
    coverage = (features.get("parse_stats") or {}).get("process_info") or {}
    if coverage.get("identified_frames") == 0:
        return index
    for flow in features.get("flows") or []:
        rows = flow.get("processes") if isinstance(flow, dict) else None
        if not rows or not all(isinstance(r, dict) and isinstance(r.get("frames"), list) for r in rows):
            continue
        for row in rows:
            instance = process_instance(row)
            frames = row.get("frames", [])
            # Earlier readers discarded unidentified candidates before saving their rows.
            # Even an unsampled legacy row cannot certify an exclusive frame.
            recorded_single = row.get("single_frames")
            single = set(recorded_single or [])
            if instance is not None and frames and recorded_single is None:
                index.legacy_observations = True
            if instance is not None:
                if isinstance(row.get("name"), str) and row["name"]:
                    index.names[instance].add(row["name"])
                if coverage.get("partial") or flow.get("processes_truncated") or row.get("count") != len(frames):
                    index.sampled.add(instance)
            for number in frames:
                frame = index.frames[number]
                frame.rows += 1  # Anonymous candidates also prevent an exclusive match.
                if instance is not None:
                    frame.candidates.add(instance)
                    frame.single |= number in single
                    # A second candidate can be anonymous or outside the retained rows.
                    frame.multiple |= recorded_single is not None and number not in single
    return index


@dataclass
class _Support:
    finding: Finding
    cited: set[int]
    uids: set[str]
    single: list[int] = field(default_factory=list)
    shared: list[int] = field(default_factory=list)

    def payload(self, sampled: bool) -> dict:
        return {
            "finding_id": self.finding.id,
            "frames": self.single[:MAX_DISPLAY_FRAMES],
            "shared_frames": self.shared[:MAX_DISPLAY_FRAMES],
            "sampled": sampled
            or self.finding.evidence_sampled
            or max(len(self.single), len(self.shared)) > MAX_DISPLAY_FRAMES,
        }


def correlate_finding_processes(features: dict, findings: list[Finding], *, include_instances: bool = False) -> dict:
    """Project cited packet evidence by instance and independently corroborated finding pairs."""
    links: list[dict] = []
    result = {"links": links, "limited": False, "legacy_observations": False}
    instances: dict[_Instance, dict] = {}
    if include_instances:
        result.update(instances=[], instances_limited=False)
    if not findings or (not include_instances and len(findings) < 2):
        return result
    index = _index_frames(features)
    result["legacy_observations"] = index.legacy_observations
    if not index.frames:
        return result
    groups: dict[_Instance, dict[str, list[_Support]]] = defaultdict(lambda: defaultdict(list))
    remaining = MAX_CITED_FRAMES
    supports_remaining = MAX_INSTANCE_SUPPORTS
    for finding in sorted(findings, key=lambda item: item.id):
        if finding.detector == "correlation":
            continue
        ref_count = sum(len(ref.frames) for ref in finding.evidence_refs)
        if ref_count > remaining:
            result["limited"] = True
            if include_instances:
                result["instances_limited"] = True
            continue
        remaining -= ref_count
        cited = {n for ref in finding.evidence_refs for n in ref.frames}
        uids = {ref.uid for ref in finding.evidence_refs if ref.uid}
        matches: dict[_Instance, _Support] = {}
        for number in sorted(n for n in cited if n in index.frames):
            frame = index.frames[number]
            for instance in frame.candidates:
                if instance not in matches:
                    matches[instance] = _Support(finding, cited, uids)
                if frame.rows > 1 or frame.multiple:
                    matches[instance].shared.append(number)
                elif frame.single:
                    matches[instance].single.append(number)
        for instance in sorted(matches):
            support = matches[instance]
            names = index.names[instance]
            if len(names) > 1:
                continue  # Conflicting executable names for one apparent lifetime.
            if support.single:
                groups[instance][finding.category].append(support)
            if include_instances and (support.single or support.shared):
                if not supports_remaining:
                    result["instances_limited"] = True
                    continue
                if instance not in instances:
                    instances[instance] = {
                        **instance._asdict(),
                        "instance_key": instance.key(),
                        "name": next(iter(names), None),
                        "findings": [],
                    }
                instances[instance]["findings"].append(support.payload(instance in index.sampled))
                supports_remaining -= 1

    if include_instances:
        result["instances"] = [instances[instance] for instance in sorted(instances)]

    checks = 0
    for instance in sorted(groups):
        families = groups[instance]
        names = index.names[instance]
        for first, second in combinations(families.values(), 2):
            for left, right in product(first, second):
                checks += 1
                if checks > MAX_PAIR_CHECKS:
                    result["limited"] = True
                    return result
                # Two labels derived from the same packet or connection cannot
                # independently corroborate a process, even with different severities.
                if (
                    left.finding.detector == right.finding.detector
                    or not left.cited.isdisjoint(right.cited)
                    or not left.uids.isdisjoint(right.uids)
                ):
                    continue
                if len(links) == MAX_LINKS:
                    result["limited"] = True
                    return result
                sampled = instance in index.sampled
                links.append(
                    {
                        **instance._asdict(),
                        "name": next(iter(names), None),
                        "left": left.payload(sampled),
                        "right": right.payload(sampled),
                    }
                )
    return result
