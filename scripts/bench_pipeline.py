"""Run an offline, reproducible benchmark of the headless PCAP pipeline.

Examples:
    PYTHONPATH=. python scripts/bench_pipeline.py --size 10MB 100MB --runs 3 --out baseline.json
    PYTHONPATH=. python scripts/bench_pipeline.py --size 10MB --compare baseline.json --out current.json

Phase times overlap because the runner executes independent stages in parallel.
The evidence-size estimate reproduces repository JSON compression but excludes
SQLite row/index overhead and evidence-snapshot tables.

Each run also reports the pipeline's persisted ``capture_metrics["perf"]``
block: per-stage wall time, child CPU, peak RSS, known byte counts, and the
partial flag. Those numbers are what later comparisons attribute to a stage.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import os
import platform
import resource
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from app import config as C
from app.analysis.narrator import build_saved_findings
from app.contracts.perf import PARALLEL_GROUPS, STAGE_ORDER
from app.database.models import Analysis, Case
from app.database.repository import JSON_COMPRESSION_LEVEL, CaseRepository
from app.pipeline.progress import CallbackProgress, ProgressEvent
from app.pipeline.runner import PipelineOptions, PipelineResult, run_pipeline
from app.pipeline.zeek import extract_ja3_from_zeek_tables
from scripts.make_bench_capture import DEFAULT_SEED, SIZES, write_capture

SCHEMA_VERSION = 1
FATAL_WARNINGS = {
    "pcap_count_unavailable",
    "pyshark_failed",
    "pyshark_no_data",
    "zeek_failed",
    "zeek_no_logs",
    "dns_analysis_failed",
    "tls_certs_failed",
    "beacon_failed",
    "carve_failed",
}


def _normalized(value):
    """Canonicalize nested detection data independent of traversal order."""
    if isinstance(value, dict):
        return {str(key): _normalized(item) for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))}
    if isinstance(value, (list, tuple, set)):
        items = [_normalized(item) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")))
    if isinstance(value, float):
        return round(value, 6) if math.isfinite(value) else None
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "to_dict"):
        return _normalized(value.to_dict())
    return value


_LINEAGE_KEYS = frozenset({"evidence", "uid", "uids", "frames", "frame_min", "frame_max"})


def _strip_lineage(value):
    """Drop packet-lineage metadata so a detection digest stays stable."""
    if isinstance(value, dict):
        return {str(key): _strip_lineage(item) for key, item in value.items() if str(key) not in _LINEAGE_KEYS}
    if isinstance(value, list):
        return [_strip_lineage(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_strip_lineage(item) for item in value)
    return value


def detection_digest(
    result: PipelineResult, *, ja3_matches: list[dict] | None = None, correlations: list | None = None
) -> str:
    """Hash the offline detector outputs, excluding runtime and temporary paths."""
    dns = result.dns_analysis or {}
    tls = result.tls_analysis or {}
    payload = {
        "dns": {
            key: dns.get(key, [] if key.endswith("detections") else {})
            for key in (
                "dga_detections",
                "tunneling_detections",
                "fast_flux_detections",
                "nxdomain_analysis",
                "query_velocity",
                "alerts",
                "high_risk_domains",
            )
        },
        "beacon_top_n": result.beacon_df_records,
        "tls": {"alerts": tls.get("alerts", {}), "certificate_alerts": tls.get("certificate_alerts", [])},
        "ja3_matches": ja3_matches or [],
        "carved_hashes": [item["sha256"] for item in result.carved_items if item.get("sha256")],
        "correlations": correlations or [],
    }
    canonical = json.dumps(
        _normalized(_strip_lineage(payload)), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _json_safe_records(table: pd.DataFrame) -> list[dict]:
    return json.loads(table.to_json(orient="records", date_format="iso"))


def _compressed_size(value) -> int:
    if not value:
        return 0
    payload = json.dumps(CaseRepository._strict_json_value(value), separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )
    return len(gzip.compress(payload, compresslevel=JSON_COMPRESSION_LEVEL, mtime=0))


def _stored_evidence_size(result: PipelineResult, *, correlations: list[dict], attack_timeline: list[dict]) -> int:
    """Match the worker's saved JSON fields and the repository's gzip settings."""
    features = dict(result.features)
    if result.beacon_df_records:
        features["beacon_records"] = result.beacon_df_records
    session_artifacts = {
        "zeek_tables": {name: _json_safe_records(table) for name, table in result.zeek_tables.items()},
        "zeek_log_paths": dict(result.zeek_log_paths),
        "carved": list(result.carved_items),
        "beacon_records": list(result.beacon_df_records),
        "pipeline_warnings": list(result.warnings),
        "pipeline_stages": list(result.stages_run),
        "duration_seconds": result.duration_seconds,
    }
    fields = (
        features,
        result.dns_analysis,
        result.tls_analysis,
        result.attack_mapping,
        result.capture_metrics,
        correlations,
        attack_timeline,
        session_artifacts,
    )
    return sum(_compressed_size(field) for field in fields)


class _StageClock:
    def __init__(self) -> None:
        self.started: dict[str, float] = {}
        self.wall: dict[str, float] = {}
        self.lock = threading.Lock()

    def on_event(self, event: ProgressEvent) -> None:
        now = time.perf_counter()
        with self.lock:
            if event.kind == "phase_start":
                self.started[event.title] = now
            elif event.kind == "phase_done" and event.title in self.started:
                self.wall[event.title] = round(now - self.started.pop(event.title), 6)


class _MemorySampler:
    def __init__(self) -> None:
        try:
            import psutil
        except ImportError:
            self.process = None
            self.method = "rusage_high_water"
        else:
            self.process = psutil.Process()
            self.method = "psutil_process_tree_50ms"
        self.peak = 0
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        if self.process is None:
            return

        def sample() -> None:
            while not self.stop_event.is_set():
                try:
                    processes = [self.process, *self.process.children(recursive=True)]
                    rss = sum(process.memory_info().rss for process in processes if process.is_running())
                    self.peak = max(self.peak, rss)
                except Exception:
                    pass
                self.stop_event.wait(0.05)

        self.thread = threading.Thread(target=sample, name="benchmark-rss", daemon=True)
        self.thread.start()

    def finish(self) -> tuple[int, str]:
        if self.process is not None:
            self.stop_event.set()
            self.thread.join(timeout=1)
            return self.peak, self.method
        current = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        children = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        multiplier = 1 if sys.platform == "darwin" else 1024
        return max(current, children) * multiplier, self.method


def _one_run(capture: Path, packet_limit: int | None) -> tuple[dict, PipelineResult]:
    clock = _StageClock()
    sampler = _MemorySampler()
    progress = CallbackProgress(callback=clock.on_event, total_phases=10)
    options = PipelineOptions(
        osint_enabled=False,
        llm_enabled=False,
        do_pyshark=True,
        do_zeek=True,
        do_carve=True,
        do_yara=False,
        pre_count=True,
        pyshark_packet_limit=packet_limit,
        osint_top_n=0,
    )
    child_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    process_count = 0
    count_lock = threading.Lock()
    original_popen = subprocess.Popen

    def counted_popen(*args, **kwargs):
        nonlocal process_count
        with count_lock:
            process_count += 1
        return original_popen(*args, **kwargs)

    # Isolate Zeek and carved output outside the worktree. The runner reads
    # these constants at call time, so the scoped patch also works in tests.
    with tempfile.TemporaryDirectory(prefix="pcap-hunter-bench-") as temp:
        temp_path = Path(temp)
        (temp_path / "zeek").mkdir()
        (temp_path / "carved").mkdir()
        sampler.start()
        start = time.perf_counter()
        try:
            with (
                patch.object(C, "ZEEK_DIR", temp_path / "zeek"),
                patch.object(C, "CARVE_DIR", temp_path / "carved"),
                patch("subprocess.Popen", side_effect=counted_popen),
            ):
                result = run_pipeline(str(capture), "benchmark", options, progress)
        finally:
            wall = time.perf_counter() - start
            peak_rss, rss_method = sampler.finish()
        fatal = FATAL_WARNINGS.intersection(result.warnings)
        if fatal:
            raise RuntimeError(f"required pipeline stages failed: {', '.join(sorted(fatal))}")
        flows = result.features.get("flows") or []
        correlations, attack_timeline = build_saved_findings(
            features=result.features,
            osint={},
            beacon_records=result.beacon_df_records,
            dns_analysis=result.dns_analysis,
            tls_analysis=result.tls_analysis,
            yara_results={},
        )
        ja3_frame, _ = extract_ja3_from_zeek_tables(result.zeek_log_paths)
        ja3_matches = []
        if not ja3_frame.empty and "ja3_client" in ja3_frame:
            ja3_matches = ja3_frame[ja3_frame["ja3_client"] != "Unknown"].to_dict("records")
        digest = detection_digest(result, ja3_matches=ja3_matches, correlations=correlations)
        evidence_bytes = _stored_evidence_size(result, correlations=correlations, attack_timeline=attack_timeline)
        child_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = {
            "wall_seconds": round(wall, 6),
            "stage_wall_seconds": dict(sorted(clock.wall.items())),
            "child_cpu_seconds": round(
                child_after.ru_utime + child_after.ru_stime - child_before.ru_utime - child_before.ru_stime, 6
            ),
            "peak_rss_bytes": peak_rss,
            "rss_method": rss_method,
            "subprocess_count": process_count,
            "stored_evidence_bytes": evidence_bytes,
            "detection_digest": digest,
            "stages_run": result.stages_run,
            "warnings": result.warnings,
            "parsed_packets": result.features.get("parse_stats", {}).get("lines_read", 0),
            "parsed_flows": len(flows),
            "perf": _persisted_perf(result, db_path=temp_path / "benchmark.db", capture=capture),
        }
    return row, result


def benchmark_capture(capture: Path, *, runs: int = 3, packet_limit: int | None = None) -> dict:
    """Benchmark one capture repeatedly with identical offline settings."""
    capture = Path(capture).expanduser().resolve()
    if not capture.is_file():
        raise FileNotFoundError(capture)
    if runs < 1:
        raise ValueError("runs must be positive")
    records = []
    first_packet_count = None
    first_flow_count = 0
    first_stats = {}
    for _ in range(runs):
        row, result = _one_run(capture, packet_limit)
        records.append(row)
        if first_packet_count is None:
            first_packet_count = result.packet_count
            first_flow_count = len(result.features.get("flows") or [])
            first_stats = dict(result.features.get("parse_stats", {}))
        elif row["detection_digest"] != records[0]["detection_digest"]:
            raise RuntimeError("detection digest changed across repeated runs of the same capture")
        del result
    return {
        "input": {
            "path": str(capture),
            "sha256": _sha256_file(capture),
            "bytes": capture.stat().st_size,
            "packets": first_packet_count,
            "flows": first_flow_count,
            "flows_scope": "parsed packets within effective limit",
            "packet_limit": first_stats.get("packet_limit"),
            "parse_limit_reached": bool(first_stats.get("limit_reached")),
        },
        "profile": "offline_pipeline_no_osint_llm_yara",
        "detection_digest": records[0]["detection_digest"],
        "runs": records,
        "summary": {
            "wall_median_seconds": round(statistics.median(row["wall_seconds"] for row in records), 6),
            "wall_min_seconds": min(row["wall_seconds"] for row in records),
            "wall_max_seconds": max(row["wall_seconds"] for row in records),
            "peak_rss_max_bytes": max(row["peak_rss_bytes"] for row in records),
            "stored_evidence_median_bytes": int(statistics.median(row["stored_evidence_bytes"] for row in records)),
            "stage_wall_median_seconds": {
                stage: round(statistics.median(row["stage_wall_seconds"].get(stage, 0) for row in records), 6)
                for stage in sorted({stage for row in records for stage in row["stage_wall_seconds"]})
            },
            **_perf_summary(records),
        },
    }


def compare_reports(current: dict, baseline: dict) -> list[str]:
    """Describe timing deltas and any detector parity failure for matching sizes."""
    lines = []
    for label, entry in current.get("benchmarks", {}).items():
        prior = baseline.get("benchmarks", {}).get(label)
        if prior is None:
            lines.append(f"{label}: missing from baseline")
            continue
        if entry.get("profile") != prior.get("profile"):
            lines.append(f"{label}: INPUT CHANGED profile differs")
        for key in ("sha256", "packet_limit", "parse_limit_reached"):
            current_value = entry.get("input", {}).get(key)
            previous_value = prior.get("input", {}).get(key)
            if current_value != previous_value:
                lines.append(f"{label}: INPUT CHANGED {key}: {previous_value} -> {current_value}")
        if entry["detection_digest"] != prior["detection_digest"]:
            lines.append(f"{label}: DIGEST CHANGED {prior['detection_digest']} -> {entry['detection_digest']}")
        old = prior["summary"]["wall_median_seconds"]
        new = entry["summary"]["wall_median_seconds"]
        delta = (new / old - 1) * 100 if old else math.nan
        lines.append(f"{label}: wall median {old:.3f}s -> {new:.3f}s ({delta:+.1f}%)")
        for key, prefix in (("stage_wall_median_seconds", ""), ("perf_stage_wall_median_seconds", "perf ")):
            old_stages = prior["summary"].get(key) or {}
            new_stages = entry["summary"].get(key) or {}
            for stage in sorted(old_stages.keys() | new_stages.keys()):
                previous = old_stages.get(stage)
                updated = new_stages.get(stage)
                before = f"{previous:.3f}s" if previous is not None else "missing"
                after = f"{updated:.3f}s" if updated is not None else "missing"
                delta_text = f" ({(updated / previous - 1) * 100:+.1f}%)" if previous and updated is not None else ""
                lines.append(f"{label} / {prefix}{stage}: {before} -> {after}{delta_text}")
    return lines


def _tool_version(command: list[str]) -> str | None:
    try:
        output = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    return (output.stdout or output.stderr).splitlines()[0] if (output.stdout or output.stderr) else None


def _hardware() -> dict:
    def sysctl(name: str) -> str | None:
        if sys.platform != "darwin":
            return None
        return _tool_version(["sysctl", "-n", name])

    return {
        "model": sysctl("hw.model") or platform.machine(),
        "logical_cpus": int(sysctl("hw.ncpu") or os.cpu_count() or 0),
        "memory_bytes": int(sysctl("hw.memsize") or 0),
        "platform": platform.platform(),
        "python": platform.python_version(),
    }


def _persisted_perf(result: PipelineResult, *, db_path: Path, capture: Path) -> dict:
    """Read the perf block through the analysis blob codec after saving it to SQLite."""
    if not result.capture_metrics or "perf" not in result.capture_metrics:
        return {}
    repo = CaseRepository(db_path=str(db_path))
    case_id = repo.create_case(Case(title="Pipeline benchmark"))
    analysis = Analysis(
        case_id=case_id,
        pcap_path=str(capture),
        packet_count=result.packet_count,
        capture_metrics=result.capture_metrics,
    )
    saved = repo.get_analysis(repo.save_analysis(analysis))
    if saved is None:
        raise RuntimeError("Benchmark analysis could not be read back after saving")
    perf = (saved.capture_metrics or {}).get("perf")
    return perf if isinstance(perf, dict) else {}


def _perf_summary(records: list[dict]) -> dict:
    """Summarize persisted stage samples and parallel CPU intervals."""
    blocks = [row.get("perf") or {} for row in records]
    stages_per_row = [block.get("stages", {}) for block in blocks]
    groups_per_row = [block.get("parallel_groups", {}) for block in blocks]
    shared = {
        stage: name
        for stages, groups in zip(stages_per_row, groups_per_row, strict=True)
        for name in groups
        for stage in PARALLEL_GROUPS[name]
        if stage in stages
    }

    def numbers(rows: list[dict], name: str, key: str) -> list[int | float]:
        return [value for row in rows if (value := row.get(name, {}).get(key)) is not None]

    def median(values: list[int | float]) -> float | None:
        return round(statistics.median(values), 6) if values else None

    wall = {}
    cpu = {}
    rss = {}
    read = {}
    written = {}
    partial = {}
    for name in STAGE_ORDER:
        if not any(name in stages for stages in stages_per_row):
            continue
        wall[name] = median(numbers(stages_per_row, name, "wall_seconds"))
        cpu[name] = None if name in shared else median(numbers(stages_per_row, name, "child_cpu_seconds"))
        rss[name] = max(numbers(stages_per_row, name, "peak_rss_bytes"), default=None)
        read[name] = median(numbers(stages_per_row, name, "bytes_read"))
        written[name] = median(numbers(stages_per_row, name, "bytes_written"))
        partial[name] = any(stages.get(name, {}).get("partial") is True for stages in stages_per_row)
    return {
        "perf_stage_wall_median_seconds": wall,
        "perf_stage_child_cpu_median_seconds": cpu,
        "perf_stage_child_cpu_groups": shared,
        "perf_parallel_child_cpu_median_seconds": {
            name: median(numbers(groups_per_row, name, "child_cpu_seconds"))
            for name in PARALLEL_GROUPS
            if any(name in groups for groups in groups_per_row)
        },
        "perf_stage_peak_rss_max_bytes": rss,
        "perf_stage_bytes_read_median": read,
        "perf_stage_bytes_written_median": written,
        "perf_stage_partial": partial,
    }


def _byte_cell(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "unavailable"
    return f"{value}"


def perf_table(report: dict) -> str:
    """Render persisted per-stage timings. Empty when a report has none."""
    lines = [
        "| Capture | Stage | Wall median | Child CPU interval median | RSS high-water max (bytes) |"
        " Bytes read | Bytes written | Partial |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    found = False
    for label, entry in report.get("benchmarks", {}).items():
        summary = entry.get("summary") or {}
        walls = summary.get("perf_stage_wall_median_seconds") or {}
        if not walls:
            continue
        found = True
        cpus = summary.get("perf_stage_child_cpu_median_seconds") or {}
        groups = summary.get("perf_parallel_child_cpu_median_seconds") or {}
        shared = summary.get("perf_stage_child_cpu_groups") or {}
        rss = summary.get("perf_stage_peak_rss_max_bytes") or {}
        reads = summary.get("perf_stage_bytes_read_median") or {}
        writes = summary.get("perf_stage_bytes_written_median") or {}
        partials = summary.get("perf_stage_partial") or {}
        for stage, wall in walls.items():
            cpu = cpus.get(stage)
            cpu_cell = f"{cpu:.3f}s" if cpu is not None else "unavailable"
            if stage in shared:
                cpu_cell = f"shared ({shared[stage]})"
            lines.append(
                f"| {label} | {stage} | {wall:.3f}s | {cpu_cell} | "
                f"{_byte_cell(rss.get(stage))} | {_byte_cell(reads.get(stage))} | {_byte_cell(writes.get(stage))} | "
                f"{'yes' if partials.get(stage) else 'no'} |"
            )
        for group, cpu in groups.items():
            cpu_cell = f"{cpu:.3f}s" if cpu is not None else "unavailable"
            lines.append(f"| {label} | {group} group | — | {cpu_cell} | — | — | — | — |")
    if not found:
        return ""
    lines.extend(
        [
            "",
            "Child CPU measures each process-wide interval. RSS is the highest observed mark for the worker or "
            "its waited-for children and can include earlier stages.",
        ]
    )
    return "\n".join(lines)


def markdown_table(report: dict) -> str:
    """Render a compact review table; detailed phase times remain in JSON."""
    lines = [
        "| Capture | Runs | Packets | Flows parsed | Wall median | Peak RSS max | Stored evidence median | Digest |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for label, entry in report["benchmarks"].items():
        sample = entry["summary"]
        source = entry["input"]
        lines.append(
            f"| {label} | {len(entry['runs'])} | {source['packets']:,} | {source['flows']:,} | "
            f"{sample['wall_median_seconds']:.2f}s | {sample['peak_rss_max_bytes'] / 1024**2:.1f} MiB | "
            f"{sample['stored_evidence_median_bytes'] / 1024**2:.2f} MiB | "
            f"{entry['detection_digest'][7:19]}… |"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--size", nargs="+", choices=SIZES, help="generate or reuse seeded benchmark captures")
    source.add_argument("--capture", type=Path, help="benchmark an existing PCAP")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--large-runs", type=int, default=1, help="run count for 1GB when included in --size")
    parser.add_argument("--packet-limit", type=int, help="parser cap; default is the application default")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--cache-dir", type=Path, default=Path("~/.cache/pcap-hunter-bench"))
    parser.add_argument("--out", type=Path, help="JSON report path")
    parser.add_argument("--compare", type=Path, help="baseline JSON for timing and detection comparison")
    args = parser.parse_args()

    benchmarks = {}
    if args.capture:
        benchmarks[args.capture.stem] = benchmark_capture(args.capture, runs=args.runs, packet_limit=args.packet_limit)
    else:
        cache_dir = args.cache_dir.expanduser()
        cache_dir.mkdir(parents=True, exist_ok=True)
        for label in args.size:
            capture = cache_dir / f"bench-v1-{label}-seed{args.seed}.pcap"
            if not capture.exists() or capture.stat().st_size != SIZES[label]:
                write_capture(capture, size_bytes=SIZES[label], seed=args.seed)
            count = args.large_runs if label == "1GB" else args.runs
            benchmarks[label] = benchmark_capture(capture, runs=count, packet_limit=args.packet_limit)
    report = {
        "schema_version": SCHEMA_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "generator_seed": args.seed if args.size else None,
        "hardware": _hardware(),
        "tools": {
            "tshark": _tool_version(["tshark", "--version"]),
            "zeek": _tool_version(["zeek", "--version"]),
            "capinfos": _tool_version(["capinfos", "--version"]),
        },
        "benchmarks": benchmarks,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(markdown_table(report))
    persisted = perf_table(report)
    if persisted:
        print(persisted)
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        differences = compare_reports(report, baseline)
        for line in differences:
            print(line)
        if any("DIGEST CHANGED" in line or "INPUT CHANGED" in line for line in differences):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
