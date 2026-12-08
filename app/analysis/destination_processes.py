"""Process observations and finding pivots for one endpoint of a saved capture."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Callable

from app.analysis.process_correlation import MAX_CITED_FRAMES, correlate_finding_processes, process_instance
from app.contracts.findings import Finding

MAX_FINDINGS_PER_PROCESS = 64


def observation_key(process: dict, position: int) -> str:
    """Unresolved identities stay on their original flow, even across identical names."""
    identity = [process.get(k) for k in ("role", "section", "interface", "pid", "start_time", "name")]
    scope = None if process_instance(process) else position
    return hashlib.sha256(json.dumps([scope, identity], separators=(",", ":")).encode()).hexdigest()[:32]


def destination_processes(
    flows: list[dict], findings: list[Finding], coverage: dict, all_annotated_flows: Callable[[], list[dict]]
):
    groups = {}
    # A retained frame can name multiple capture-host candidates.
    by_frame = defaultdict(list)
    instances = {}
    partial = bool(coverage.get("partial"))
    for flow in flows:
        seen = set()
        partial |= bool(flow["processes_truncated"])
        for proc in flow["processes"]:
            key = observation_key(proc, flow["position"])
            if key not in groups:
                groups[key] = {
                    "key": key,
                    **{k: proc.get(k) for k in ("role", "section", "interface", "pid", "name", "start_time")},
                    "flow_count": 0,
                    "findings": {},
                }
                instances[key] = process_instance(proc)
            if key not in seen:
                groups[key]["flow_count"] += 1
                seen.add(key)
            frames = proc["frames"]
            single = set(proc.get("single_frames") or [])
            partial |= proc["count"] > len(frames)
            certified = proc.get("role") == "native" and proc.get("single_frames") is not None
            for frame in frames:
                basis = "shared" if certified else "observed"
                if certified and frame in single:
                    basis = "direct"
                by_frame[frame].append((key, basis))

    titles = {f.id: f.title for f in findings}
    direct = defaultdict(set)
    rank = {"related": 0, "observed": 1, "shared": 2, "direct": 3}

    def add(key, finding_id, basis):
        entries = groups[key]["findings"]
        if finding_id not in entries or rank[entries[finding_id]["basis"]] < rank[basis]:
            entries[finding_id] = {"id": finding_id, "title": titles[finding_id], "basis": basis}

    limited = False
    budget = MAX_CITED_FRAMES
    for finding in sorted(findings, key=lambda f: f.id):
        size = sum(len(ref.frames) for ref in finding.evidence_refs)
        if size > budget:
            limited = True
            continue
        budget -= size
        for ref in finding.evidence_refs:
            for frame in ref.frames:
                candidates = by_frame.get(frame, ())
                for key, basis in candidates:
                    if len(candidates) > 1:
                        basis = "shared"
                    add(key, finding.id, basis)
                    if basis == "direct" and instances[key]:
                        direct[instances[key], finding.id].add(key)

    if direct and len(findings) > 1:
        pairs = correlate_finding_processes(
            {"flows": all_annotated_flows(), "parse_stats": {"process_info": coverage}}, findings
        )
        limited |= pairs["limited"]
        for pair in pairs["links"]:
            identity = process_instance({**pair, "role": "native"})
            left, right = pair["left"]["finding_id"], pair["right"]["finding_id"]
            for here, there in ((left, right), (right, left)):
                for key in direct.get((identity, here), ()):
                    add(key, there, "related")
    for group in groups.values():
        ordered = sorted(group["findings"].values(), key=lambda f: (-rank[f["basis"]], f["title"], f["id"]))
        limited |= len(ordered) > MAX_FINDINGS_PER_PROCESS
        group["findings"] = ordered[:MAX_FINDINGS_PER_PROCESS]
    return {
        "processes": sorted(groups.values(), key=lambda g: (-g["flow_count"], g["name"] or "", g["key"])),
        "partial": partial,
        "findings_limited": limited,
    }
