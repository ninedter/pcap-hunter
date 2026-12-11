"""Process observations and finding pivots for one endpoint of a saved capture."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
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


def process_endpoints(rows, instance_key: str, protocol: str, partial: bool):
    """Project saved flow endpoints for one native lifetime, counting a flow once per IP."""
    endpoints = {}
    names = set()
    for src, dst, proto, packets, byte_count, processes, truncated in rows:
        # Check conflicting names across the entire snapshot, including other protocols.
        matches = []
        observations = json.loads(processes)
        for obs in observations:
            if not isinstance(obs, dict):
                continue
            instance = process_instance(obs)
            if instance and instance.key() == instance_key:
                if isinstance(obs.get("name"), str) and obs["name"]:
                    names.add(obs["name"])
                if isinstance(obs.get("frames"), list) and obs["frames"]:
                    matches.append(obs)
        proto = proto or "UNKNOWN"
        if not matches or (protocol and proto != protocol):
            continue
        partial |= bool(truncated) or any(p.get("count") != len(p["frames"]) for p in matches)
        # A frame seen under a second candidate cannot certify exclusive attribution.
        exclusive = set().union(*(set(p.get("single_frames") or ()).intersection(p["frames"]) for p in matches))
        if exclusive and len(observations) > 1:
            counts = Counter(
                n
                for obs in observations
                if isinstance(obs, dict)
                for n in exclusive.intersection(obs.get("frames") or ())
            )
            exclusive = {n for n in exclusive if counts[n] == 1}
        candidate = not exclusive
        for ip in {src, dst} - {""}:
            if ip not in endpoints:
                endpoints[ip] = dict(ip=ip, flow_count=0, candidate_count=0, packets=0, byte_count=0, protocols=set())
            endpoint = endpoints[ip]
            endpoint["flow_count"] += 1
            endpoint["candidate_count"] += int(candidate)
            endpoint["packets"] += int(packets or 0)
            endpoint["byte_count"] += int(byte_count or 0)
            endpoint["protocols"].add(proto)
    if len(names) > 1:
        endpoints.clear()
    ordered = sorted(endpoints.values(), key=lambda row: (-row["packets"], row["ip"]))
    for row in ordered:
        row["protocols"] = sorted(row["protocols"])
    return ordered, partial, len(names) > 1
