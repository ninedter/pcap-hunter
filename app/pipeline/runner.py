# app/pipeline/runner.py
"""Headless end-to-end pipeline runner.

Public surface (importable):
    PipelineOptions   — tunable knobs for a single pipeline run
    PipelineResult    — structured output (case_id, packet_count, stages_run, warnings)
    run_pipeline()    — end-to-end execution

Both the Streamlit UI (via StreamlitProgressAdapter) and the API worker
(via CallbackProgress) drive this function. Neither this module nor the stages
it imports load streamlit at import time (``app.pipeline.state`` resolves it
lazily), so the runner is safe to call from any process — including ones where
streamlit is not installed (guarded by tests/test_pipeline_headless_import.py).

Caller responsibilities:
    * Create the Case row before calling (run_pipeline does not write to the DB).
    * Persist PipelineResult and any features/iocs returned via repository APIs.
    * Provide a Progress implementation appropriate for the calling context.

The runner is best-effort: stages that fail (e.g., LLM offline, OSINT not
configured) are recorded in ``result.warnings`` rather than raising. Hard
failures (corrupt PCAP, disk full) raise ``RuntimeError``.
"""

from __future__ import annotations

import contextvars
import logging
import math
import pathlib
import re
import shutil
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from threading import Barrier
from typing import cast

import pandas as pd

from app import config as C
from app.analysis.visibility import build_capture_metrics
from app.contracts.analysis import CaptureInput
from app.contracts.blobs import JsonValue
from app.contracts.perf import attach_perf
from app.detectors.profiles import load_detection_profile
from app.pipeline.beacon import rank_beaconing
from app.pipeline.carve import WARNING_CARVE_TRUNCATED, CarveError, carve_http_payloads
from app.pipeline.dns_analysis import analyze_dns
from app.pipeline.http_analysis import WARNING_HTTP_ANALYSIS_TRUNCATED, analyze_http
from app.pipeline.pcap_count import count_packets_fast
from app.pipeline.perf import PerfCollector, file_size, sum_file_sizes
from app.pipeline.progress import WARNING_JOB_DEADLINE, DeadlinePhaseHandle, JobDeadline, Progress
from app.pipeline.pyshark_pass import parse_pcap_pyshark
from app.pipeline.tls_certs import analyze_certificates, deep_certificate_extraction_reason
from app.pipeline.tshark_fused import (
    FusedSession,
    activate_fused_session,
    current_fused_session,
    reset_fused_session,
)
from app.pipeline.zeek import (
    ATTR_BAD_LINES,
    ATTR_TOTAL_ROWS,
    ATTR_TRUNCATED,
    WARNING_ZEEK_LOG_SCRUB_FAILED,
    load_zeek_any,
    merge_zeek_dns,
    redact_zeek_frame,
    run_zeek,
    scrub_password_logs,
)
from app.pipeline.zeek_files import extract_file_hashes
from app.pipeline.zeek_notice import analyze_notices
from app.security.egress import EgressPolicy
from app.services.paths import DataPaths
from app.threat_intel.attack_mapping import ATTACKMapper
from app.utils.retention import carved_ttl_days
from app.utils.string_utils import uniq_sorted

logger = logging.getLogger(__name__)

# Warning codes that may appear in PipelineResult.warnings. These are part of the
# API's wire-format contract — keep them stable.
WARNING_PCAP_COUNT_UNAVAILABLE = "pcap_count_unavailable"
WARNING_PYSHARK_FAILED = "pyshark_failed"
WARNING_PYSHARK_NO_DATA = "pyshark_no_data"
WARNING_ZEEK_FAILED = "zeek_failed"
WARNING_ZEEK_NO_LOGS = "zeek_no_logs"
# Partial-coverage warnings: the stage ran, but did not see everything.
WARNING_PYSHARK_LINES_SKIPPED = "pyshark_lines_skipped"  # malformed tshark lines dropped
WARNING_PYSHARK_TIMEOUT = "pyshark_timeout"  # PYSHARK_TIMEOUT_SECONDS hit; flows are partial
WARNING_ZEEK_ROWS_CAPPED = "zeek_rows_capped"  # a log exceeded ZEEK_ANALYSIS_MAX_ROWS
WARNING_ZEEK_BAD_LINES = "zeek_bad_lines"  # malformed Zeek log lines skipped
WARNING_TLS_CERTS_TIMEOUT = "tls_certs_timeout"  # TLS_EXTRACT_TIMEOUT_SECONDS hit; certs are partial
WARNING_CARVE_TIMEOUT = "carve_timeout"  # CARVE_TIMEOUT_SECONDS hit; carved files are partial
WARNING_DNS_ANALYSIS_FAILED = "dns_analysis_failed"
WARNING_TLS_CERTS_FAILED = "tls_certs_failed"
WARNING_BEACON_FAILED = "beacon_failed"
WARNING_CARVE_FAILED = "carve_failed"
WARNING_HTTP_ANALYSIS_FAILED = "http_analysis_failed"
WARNING_ZEEK_NOTICE_FAILED = "zeek_notice_failed"
WARNING_ZEEK_FILES_FAILED = "zeek_files_failed"


def _derive_run_id(case_id: str) -> str:
    """Unique, path-safe directory name for one pipeline run.

    The API job queue runs up to two pipeline processes concurrently, and Zeek
    writes fixed-name logs (conn.log, dns.log, ...) into its output cwd — so
    runs must never share an output directory or they silently clobber each
    other's logs. The uuid suffix keeps concurrent and repeated runs of the
    same case distinct; sanitization keeps hostile case_ids inside the base dir.
    """
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", case_id or "")[:40].lstrip(".") or "run"
    return f"{safe}_{uuid.uuid4().hex[:8]}"


def _prune_stale_run_dirs(base_dir: pathlib.Path, max_age_seconds: float) -> None:
    """Best-effort removal of per-run subdirectories older than the retention window.

    Only directories are touched — loose files from the old flat layout are left
    alone. Errors are swallowed: pruning must never break an analysis run.
    """
    try:
        entries = list(base_dir.iterdir())
    except OSError:
        return
    cutoff = time.time() - max_age_seconds
    for entry in entries:
        try:
            if entry.is_dir() and not entry.is_symlink() and entry.stat().st_mtime < cutoff:
                shutil.rmtree(entry, ignore_errors=True)
        except OSError:
            continue


def _carved_run_retention_seconds() -> int:
    """Resolve carved run-dir expiry with the same zero/invalid semantics as API GC."""
    return carved_ttl_days() * 24 * 3600


@dataclass
class PipelineOptions:
    """Tunable knobs for a pipeline run."""

    osint_enabled: bool = True
    llm_enabled: bool = True
    egress_policy: EgressPolicy = EgressPolicy.OFFLINE
    do_pyshark: bool = True
    do_zeek: bool = True
    do_carve: bool = True
    do_yara: bool = True
    pre_count: bool = True
    # None = use C.DEFAULT_PYSHARK_LIMIT; positive int = hard cap on parsed packets;
    # 0 (or negative) = explicitly unlimited.
    pyshark_packet_limit: int | None = None
    osint_top_n: int = 50
    deadline: JobDeadline | None = None
    detection_profile: str = "default"


@dataclass
class PipelineResult:
    """Structured output of a pipeline run."""

    case_id: str = ""
    analysis_id: str | None = None
    packet_count: int = 0
    duration_seconds: float = 0.0
    stages_run: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    summary_narrative: str | None = None
    mitre_techniques: list[str] = field(default_factory=list)
    attack_mapping: dict | None = None
    capture_metrics: dict | None = None
    dns_analysis: dict = field(default_factory=dict)
    tls_analysis: dict = field(default_factory=dict)
    beacon_df_records: list[dict] = field(default_factory=list)
    http_analysis: dict = field(default_factory=dict)
    notice_analysis: dict = field(default_factory=dict)
    zeek_file_hashes: list = field(default_factory=list)

    # Intermediate state — available to callers (e.g. Streamlit) that need to run
    # further stages (YARA, OSINT, JA3) on top of the runner output.  Not serialized
    # by to_dict() since the API constructs its response from the fields above.
    # zeek_log_paths points at this run's private output dir (ZEEK_DIR/<run_id>) —
    # consumers must use it instead of reconstructing paths from the shared base dir.
    features: dict = field(default_factory=dict)
    zeek_tables: dict = field(default_factory=dict)
    zeek_log_paths: dict[str, str] = field(default_factory=dict)
    carved_items: list[dict] = field(default_factory=list)
    deadline: JobDeadline | None = None
    capture_input: CaptureInput | None = None
    timing: PerfCollector = field(default_factory=PerfCollector, repr=False, compare=False)

    @contextmanager
    def time_optional_stage(self, name: str, *, enabled: bool = True) -> Iterator[Callable[[], None] | None]:
        """Time configured follow-up work and let the caller report truncation."""
        if not enabled:
            yield None
            return
        with self.timing.stage(name) as sample:
            yield sample.mark_partial

    def refresh_perf(self) -> None:
        """Add completed stage samples to capture metrics before saving."""
        block = self.timing.to_block()
        if not block["stages"]:
            return
        if self.capture_metrics is None:
            self.capture_metrics = {}
        previous = self.capture_metrics.get("perf")
        if isinstance(previous, dict):
            for key in ("stages", "parallel_groups"):
                original = previous.get(key)
                if isinstance(original, dict):
                    # Both entries are mappings in every block from the collector.
                    current = cast("dict[str, JsonValue]", block[key])
                    block[key] = {**original, **current}
        attach_perf(self.capture_metrics, block)

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "analysis_id": self.analysis_id,
            "packet_count": self.packet_count,
            "duration_seconds": self.duration_seconds,
            "stages_run": list(self.stages_run),
            "warnings": list(self.warnings),
            "summary_narrative": self.summary_narrative,
            "mitre_techniques": list(self.mitre_techniques),
            "attack_mapping": self.attack_mapping,
            "capture_metrics": self.capture_metrics,
            "dns_analysis": dict(self.dns_analysis),
            "tls_analysis": dict(self.tls_analysis),
            "beacon_df_records": list(self.beacon_df_records),
            "http_analysis": dict(self.http_analysis),
            "notice_analysis": dict(self.notice_analysis),
            "zeek_file_hashes": list(self.zeek_file_hashes),
        }


def resolve_packet_limit(value: int | None) -> int:
    """Resolve ``PipelineOptions.pyshark_packet_limit`` to the value the parser gets.

    Args:
        value: The option as supplied by the caller.

    Returns:
        ``C.DEFAULT_PYSHARK_LIMIT`` for ``None`` (or an unusable value), ``0`` —
        meaning unlimited — for zero/negative values, otherwise the value itself.
    """
    if value is None or isinstance(value, bool):
        return int(C.DEFAULT_PYSHARK_LIMIT)
    try:
        limit = int(value)
    except (TypeError, ValueError):
        return int(C.DEFAULT_PYSHARK_LIMIT)
    return limit if limit > 0 else 0


# Zeek logs whose full tables an analyzer reads: ``analyze_dns`` and ``merge_zeek_dns``
# read dns.log, ``analyze_certificates`` reads ssl.log, and the http/notice/files
# detectors read those three logs. Every other log is only stored and displayed,
# so it is loaded at display size and never held in memory in full.
ZEEK_ANALYZED_LOGS = frozenset({"dns.log", "ssl.log", "x509.log", "http.log", "notice.log", "files.log"})


def _run_detector(frame: pd.DataFrame | None, fn: Callable) -> tuple[dict | None, Exception | None]:
    """Call one Zeek-log detector. The frame is not retained after the call.

    Args:
        frame: Loaded log, or None when that log was not produced.
        fn: Detector entry point. It must copy what it needs and return a dict.

    Returns:
        ``(result, None)`` on success, ``(None, None)`` when there is no log,
        ``(None, exc)`` when the detector raised.
    """
    if frame is None:
        return None, None
    try:
        result = fn(frame)
    except Exception as exc:
        return None, exc
    return result if isinstance(result, dict) else {}, None


def _zeek_row_accounting(full: pd.DataFrame, display: pd.DataFrame, *, analyzed_log: bool = True) -> dict:
    """Describe how much of one Zeek log was loaded, analyzed and kept for display.

    Args:
        full: The table as loaded (``df.attrs`` carries the in-file row counts).
        display: The stored/displayed sample of it.
        analyzed_log: False for a log no analyzer consumes. Such a log is loaded at
            display size only; that is sampling for display, not truncated analysis,
            so it is reported against the rows in the file and never as a row-cap hit.

    Returns:
        ``total_rows`` (rows in the file), ``loaded_rows`` (rows read into memory),
        ``analyzed_rows`` (rows available to analyzers, or the rows in the file for a
        display-only log), ``displayed_rows``, ``bad_lines`` and the truncation flags.
    """
    loaded = len(full)
    total = full.attrs.get(ATTR_TOTAL_ROWS)
    total = int(total) if isinstance(total, int) and total >= loaded else loaded
    bad_lines = int(full.attrs.get(ATTR_BAD_LINES) or 0)
    analyzed = loaded if analyzed_log else max(loaded, total - bad_lines)
    return {
        "total_rows": total,
        "loaded_rows": loaded,
        "analyzed_rows": analyzed,
        "displayed_rows": len(display),
        "bad_lines": bad_lines,
        "analysis_truncated": bool(full.attrs.get(ATTR_TRUNCATED)) if analyzed_log else False,
        "display_truncated": len(display) < analyzed,
    }


def run_pipeline(
    pcap_path: str,
    case_id: str,
    options: PipelineOptions,
    progress: Progress,
    heartbeat: Callable[[], None] | None = None,
    *,
    packet_count_checkpoint: Callable[[int], None] | None = None,
    parsing_checkpoint: Callable[[PipelineResult], None] | None = None,
    parse_stage_checkpoint: Callable[[str, PipelineResult], None] | None = None,
) -> PipelineResult:
    """Run the 10-stage pipeline against ``pcap_path`` and return a structured result.

    Stages 2 (PyShark) and 3 (Zeek) run concurrently via ThreadPoolExecutor when both
    are enabled — they're I/O-bound subprocesses against the same pcap and independent
    until the merge step.  After that join, stages 4–7 (DNS, TLS, beaconing, carving)
    fan out into a second ThreadPoolExecutor — they are mutually independent, and the
    main thread assembles ``stages_run``/``warnings`` in canonical order after the join
    so the output stays deterministic.  Each stage is gated by its corresponding
    ``PipelineOptions`` flag. Failures in individual stages are recorded in
    ``result.warnings`` rather than aborting the run.
    """
    profile = load_detection_profile(options.detection_profile)
    start = time.time()
    filename = pathlib.Path(pcap_path).name
    stages_run: list[str] = []
    warnings: list[str] = []

    # Per-run output dirs: concurrent jobs (API queue, max_workers=2) must never
    # share Zeek/carve output or they clobber each other's fixed-name artifacts.
    run_id = _derive_run_id(case_id)
    paths = DataPaths.resolve()
    # Preserve the C.*_DIR patch points while the older stage tests and
    # callers transition. Unpatched aliases leave the dynamic data root in use.
    zeek_base = pathlib.Path(C.ZEEK_DIR).resolve() if C._DATA_PATHS.zeek != C.ZEEK_DIR else paths.zeek
    carve_base = pathlib.Path(C.CARVE_DIR).resolve() if C._DATA_PATHS.carved != C.CARVE_DIR else paths.carved
    zeek_run_dir = DataPaths._run_child(zeek_base, run_id)
    carve_run_dir = DataPaths._run_child(carve_base, run_id)
    # JA3 rows are persisted before cleanup, so saved cases can outlive raw logs.
    if options.do_zeek:
        _prune_stale_run_dirs(zeek_base, C.RUN_DIR_RETENTION_SECONDS)
    if options.do_carve:
        carved_retention_seconds = _carved_run_retention_seconds()
        if carved_retention_seconds:
            _prune_stale_run_dirs(carve_base, carved_retention_seconds)

    # Working state accumulated across stages — declared up front so analyzer
    # returns always have safe defaults even when their stage is skipped or fails.
    features: dict = {
        "flows": [],
        "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": []},
    }
    # zeek_tables holds the leading ZEEK_DISPLAY_ROWS rows of each log — what is
    # returned, shown and persisted. zeek_full holds what the analyzers read (every
    # row up to ZEEK_ANALYSIS_MAX_ROWS, for the logs in ZEEK_ANALYZED_LOGS only) and
    # is released as soon as the DNS/TLS analyzers have finished.
    zeek_tables: dict = {}
    zeek_full: dict = {}
    zeek_coverage: dict[str, dict] = {}
    zeek_log_paths: dict[str, str] = {}
    packet_limit = resolve_packet_limit(options.pyshark_packet_limit)
    total_pkts: int | None = None
    dns_result: dict = {}
    tls_result: dict = {}
    beacon_records: list[dict] = []
    carved: list[dict] = []
    http_analysis: dict = {}
    notice_analysis: dict = {}
    zeek_file_hashes: list[dict] = []

    def _emit_heartbeat() -> None:
        if heartbeat is not None:
            heartbeat()

    # Samples are best-effort. A timer failure is logged inside the collector
    # and must not change stage results or the detection digest.
    perf = PerfCollector()
    pcap_bytes = file_size(pcap_path)

    def _time_detector(stage_name: str, frame: pd.DataFrame | None, fn: Callable, *, partial: bool = False):
        if frame is None:
            return None, None
        with perf.stage(stage_name) as sample:
            if partial:
                sample.mark_partial()
            return _run_detector(frame, fn)

    # --- Stage 1: Packet counting (tshark) ---
    if options.pre_count:
        with perf.stage("pcap_count") as sample:
            h = progress.start_phase("Packet counting (tshark)")
            h.set(5, "Counting packets…")
            try:
                total_pkts = count_packets_fast(pcap_path, on_incomplete_timeout=sample.mark_partial)
            except Exception as exc:
                logger.warning("pcap_count failed for %s: %s", filename, exc)
                total_pkts = None
            if total_pkts is None:
                warnings.append(WARNING_PCAP_COUNT_UNAVAILABLE)
                h.done("Count unavailable.")
            else:
                sample.set_bytes(read=pcap_bytes)
                stages_run.append("pcap_count")
                if packet_count_checkpoint is not None:
                    packet_count_checkpoint(total_pkts)
                h.done(f"Found ~{total_pkts:,} packets.")
        _emit_heartbeat()

    # --- Stages 2 & 3: PyShark + Zeek (parallel when both enabled) ---
    #
    # IMPORTANT: Phase handles must be created on the main thread because
    # Streamlit widget creation (st.progress, st.caption, etc.) requires
    # the ScriptRunContext which is only available on the main thread.
    # Worker threads receive pre-created handles and only call set()/done().
    def _run_pyshark(h) -> None:
        with perf.stage("pyshark_pass") as sample:
            _run_pyshark_body(h, sample)

    def _run_pyshark_body(h, sample) -> None:
        nonlocal features
        try:
            features = parse_pcap_pyshark(
                pcap_path,
                limit_packets=packet_limit,
                phase=h,
                total_packets=total_pkts,
                progress_every=250,
            )
            if not features.get("flows") and not any(features.get("artifacts", {}).values()):
                warnings.append(WARNING_PYSHARK_NO_DATA)
            parse_stats = features.get("parse_stats")
            if not isinstance(parse_stats, dict):
                parse_stats = {}
            if parse_stats.get("scan_complete") is True:
                sample.set_bytes(read=pcap_bytes)
            elif parse_stats.get("timed_out") or parse_stats.get("limit_reached"):
                sample.mark_partial()
            if parse_stats.get("timed_out"):
                logger.warning("Packet parse for %s timed out; flows are partial", filename)
                warnings.append(WARNING_PYSHARK_TIMEOUT)
            if parse_stats.get("skipped_lines"):
                logger.warning(
                    "Packet parse for %s skipped %s malformed line(s)", filename, parse_stats.get("skipped_lines")
                )
                warnings.append(WARNING_PYSHARK_LINES_SKIPPED)
            stages_run.append("pyshark_pass")
            h.done("Packet parsing complete.")
        except Exception as exc:
            logger.error("PyShark failed for %s: %s", filename, exc)
            warnings.append(WARNING_PYSHARK_FAILED)
            h.done("Parsing failed.")

    def _run_zeek(h) -> None:
        with perf.stage("zeek") as sample:
            _run_zeek_body(h, sample)

    def _run_zeek_body(h, sample) -> None:
        nonlocal zeek_tables
        try:
            logs = run_zeek(pcap_path, str(zeek_run_dir), phase=h)
        except Exception as exc:
            if isinstance(exc, subprocess.TimeoutExpired):
                sample.mark_partial()
            logger.error("Zeek failed for %s: %s", filename, exc)
            logs = {}
            warnings.append(WARNING_ZEEK_FAILED)
        # Also scrub site policy logs that the loader does not normally expose,
        # and partial output left behind by a failed Zeek invocation.
        raw_logs = {path.name: str(path) for path in zeek_run_dir.glob("*.log")}
        raw_logs.update(logs)
        failed_logs = scrub_password_logs(raw_logs)
        if failed_logs:
            sample.mark_partial()
            warnings.append(WARNING_ZEEK_LOG_SCRUB_FAILED)
            logs = {name: path for name, path in logs.items() if name not in failed_logs}
        if logs:
            sample.set_bytes(read=pcap_bytes, written=sum_file_sizes(logs.values()))
            zeek_log_paths.update(logs)
            row_cap = C.ZEEK_ANALYSIS_MAX_ROWS if C.ZEEK_ANALYSIS_MAX_ROWS > 0 else None
            display_rows = max(0, C.ZEEK_DISPLAY_ROWS)
            for name, log_path in logs.items():
                analyzed_log = name in ZEEK_ANALYZED_LOGS
                try:
                    # A log no analyzer reads is loaded at display size (the loader
                    # still counts every row in the file for the coverage report).
                    df = load_zeek_any(log_path, max_rows=row_cap if analyzed_log else max(1, display_rows))
                except Exception as exc:
                    logger.warning("Could not load Zeek log %s: %s", name, exc)
                    df = pd.DataFrame()
                if not isinstance(df, pd.DataFrame):
                    df = pd.DataFrame()
                # Analyzers get every loaded row; only the stored/displayed copy is sampled.
                # The sample is an independent copy so releasing the full table frees it.
                zeek_tables[name] = redact_zeek_frame(df.head(display_rows))
                if analyzed_log:
                    zeek_full[name] = df
                zeek_coverage[name] = _zeek_row_accounting(df, zeek_tables[name], analyzed_log=analyzed_log)
                del df
            if any(entry["analysis_truncated"] for entry in zeek_coverage.values()):
                sample.mark_partial()
                warnings.append(WARNING_ZEEK_ROWS_CAPPED)
            if any(entry["bad_lines"] for entry in zeek_coverage.values()):
                warnings.append(WARNING_ZEEK_BAD_LINES)
            stages_run.append("zeek")
            h.done("Zeek logs loaded.")
        else:
            if not failed_logs and WARNING_ZEEK_FAILED not in warnings:
                warnings.append(WARNING_ZEEK_NO_LOGS)
            h.done("Zeek produced no logs.")

    def checkpoint_stage(stage: str) -> None:
        if parse_stage_checkpoint is None or stage not in stages_run:
            return
        packet_stage = stage == "pyshark_pass"
        stage_features: dict = features if packet_stage else {"coverage": {"zeek": zeek_coverage}}
        parse_stats = stage_features.get("parse_stats", {})
        parse_stage_checkpoint(
            stage,
            PipelineResult(
                case_id=case_id,
                packet_count=total_pkts if total_pkts is not None else parse_stats.get("lines_read", 0),
                duration_seconds=time.time() - start,
                stages_run=[name for name in stages_run if name in ("pcap_count", stage)],
                warnings=list(warnings),
                features=stage_features,
                zeek_tables={} if packet_stage else zeek_tables,
                zeek_log_paths={} if packet_stage else zeek_log_paths,
                capture_metrics={"perf": perf.to_block()},
            ),
        )

    if options.do_pyshark and options.do_zeek:
        # Create phase handles on the main thread (widget creation needs ScriptRunContext),
        # then pass them to worker threads which only update existing widgets.
        h_pyshark = progress.start_phase("Parsing Packets")
        h_zeek = progress.start_phase("Zeek processing")
        with perf.parallel("parse"), ThreadPoolExecutor(max_workers=2, thread_name_prefix="pipeline") as pool:
            futures = {pool.submit(_run_pyshark, h_pyshark): "pyshark_pass", pool.submit(_run_zeek, h_zeek): "zeek"}
            for fut in as_completed(futures):
                fut.result()  # re-raises if the callable raised past our try/except
                checkpoint_stage(futures[fut])
        _emit_heartbeat()
    elif options.do_pyshark:
        h_pyshark = progress.start_phase("Parsing Packets")
        _run_pyshark(h_pyshark)
        checkpoint_stage("pyshark_pass")
        _emit_heartbeat()
    elif options.do_zeek:
        h_zeek = progress.start_phase("Zeek processing")
        _run_zeek(h_zeek)
        checkpoint_stage("zeek")
        _emit_heartbeat()

    # Merge Zeek DNS queries into artifacts (only meaningful when both stages ran)
    if options.do_pyshark and options.do_zeek and zeek_tables:
        try:
            features = merge_zeek_dns(zeek_full, features)
        except Exception as exc:
            logger.warning("merge_zeek_dns failed: %s", exc)

    # Row accounting rides on `features` so it is persisted with the analysis and
    # every later rebuild of the capture metrics can still report partial coverage.
    if zeek_coverage and isinstance(features, dict):
        features.setdefault("coverage", {})["zeek"] = zeek_coverage

    # Conn uids are read here, at the analyzer cap, so the display load of
    # conn.log above stays at ZEEK_DISPLAY_ROWS. A bad log must not fail the run.
    try:
        from app.services.lineage import attach_conn_uids

        attach_conn_uids(features.get("flows") or [], zeek_log_paths.get("conn.log"))
    except Exception:
        logger.warning("conn uid lineage failed", exc_info=True)

    if parsing_checkpoint is not None:
        parsing_checkpoint(
            PipelineResult(
                case_id=case_id,
                packet_count=total_pkts or 0,
                duration_seconds=time.time() - start,
                stages_run=list(stages_run),
                warnings=list(warnings),
                features=features,
                zeek_tables=zeek_tables,
                zeek_log_paths=zeek_log_paths,
                capture_metrics={"perf": perf.to_block()},
            )
        )

    # --- Stages 4-7: post-parse analysis fan-out ---
    # DNS + TLS read the full Zeek tables (zeek_full); beacon reads features["flows"]; carve reads only the
    # pcap. They are mutually independent, so run them concurrently. Phase handles are
    # created on the main thread (Streamlit ScriptRunContext requirement) — workers only
    # call set()/done(). Workers never mutate shared state: each writes its own key in
    # `outcomes`, and the carve hash-backfill happens after the join.
    canonical = ("dns_analysis", "tls_certs", "beacon", "carve")
    outcomes: dict[str, dict] = {}

    def _run_dns(h) -> None:
        with perf.stage("dns_analysis") as sample:
            if (zeek_coverage.get("dns.log") or {}).get("analysis_truncated"):
                sample.mark_partial()
            try:
                outcomes["dns_analysis"] = {"result": analyze_dns(zeek_full, phase=h, profile=profile) or {}}
                h.done("DNS analysis complete.")
            except Exception as exc:
                logger.error("DNS analysis failed: %s", exc)
                outcomes.setdefault("dns_analysis", {"warning": WARNING_DNS_ANALYSIS_FAILED})
                h.done("DNS analysis failed.")

    def _run_tls(h) -> None:
        with perf.stage("tls_certs") as sample:
            if fused_timers_ready is not None:
                fused_timers_ready.wait()
            if (zeek_coverage.get("ssl.log") or {}).get("analysis_truncated"):
                sample.mark_partial()
            try:
                tls_out = analyze_certificates(pcap_path=pcap_path, zeek_tables=zeek_full, phase=h) or {}
                entry: dict = {"result": tls_out}
                if isinstance(tls_out, dict) and tls_out.get("timed_out"):
                    logger.warning("TLS certificate extraction for %s timed out; results are partial", filename)
                    entry["partial_warning"] = WARNING_TLS_CERTS_TIMEOUT
                    sample.mark_partial()
                elif isinstance(tls_out, dict) and tls_out.get("tshark_scan_complete") is True:
                    sample.set_bytes(read=pcap_bytes)
                outcomes["tls_certs"] = entry
                h.done("TLS analysis complete.")
            except Exception as exc:
                logger.error("TLS analysis failed: %s", exc)
                outcomes.setdefault("tls_certs", {"warning": WARNING_TLS_CERTS_FAILED})
                h.done("TLS analysis failed.")

    def _run_beacon(h) -> None:
        with perf.stage("beacon"):
            _run_beacon_body(h)

    def _run_beacon_body(h) -> None:
        try:
            h.set(30, "Scoring flows…")
            beacon_df = rank_beaconing(features["flows"], top_n=20, profile=profile)
            if not isinstance(beacon_df, pd.DataFrame):
                beacon_df = pd.DataFrame()
            h.set(90, "Sorting top candidates…")
            records = beacon_df.to_dict("records") if not beacon_df.empty else []
            # pkt_times/pkt_lens are analysis inputs, not outputs — keep records lean for session state
            for rec in records:
                rec.pop("pkt_times", None)
                rec.pop("pkt_lens", None)
                # Pandas fills absent metrics with NaN, which strict JSON (the agent
                # result spool, the database) rejects. "Not measured" is None.
                for key, value in rec.items():
                    if isinstance(value, float) and not math.isfinite(value):
                        rec[key] = None
                # A partial evidence column is NaN, then None. Absent means no lineage.
                evidence = rec.get("evidence")
                if not isinstance(evidence, list) or not evidence:
                    rec.pop("evidence", None)
            outcomes["beacon"] = {"result": records}
            h.done("Beaconing step complete.")
        except Exception as exc:
            logger.error("Beaconing failed: %s", exc)
            outcomes.setdefault("beacon", {"warning": WARNING_BEACON_FAILED})
            h.done("Beaconing failed.")

    def _run_carve(h) -> None:
        with perf.stage("carve") as sample:
            if fused_timers_ready is not None:
                fused_timers_ready.wait()
            if options.deadline is not None and options.deadline.expired():
                sample.mark_partial()
                sample.set_bytes(read=0, written=0)
                outcomes["carve"] = {"warning": WARNING_JOB_DEADLINE}
                h.done("HTTP carving skipped: job deadline reached.")
                return
            _run_carve_body(h, sample)

    def _run_carve_body(h, sample) -> None:
        try:
            session = current_fused_session()
            # The fused read records truncation and deadline warnings on the session.
            # Standalone carving appends to the list this call passes in.
            carve_warnings = session.warnings if session is not None else []
            if session is not None and session.carve_phase is not None:
                carve_phase = session.carve_phase
            else:
                carve_phase = DeadlinePhaseHandle(h, options.deadline) if options.deadline is not None else h
            carve_options = {"deadline": options.deadline} if options.deadline is not None else {}
            carved_out = carve_http_payloads(
                pcap_path, str(carve_run_dir), phase=carve_phase, warnings=carve_warnings, **carve_options
            )
            entry: dict = {"result": list(carved_out), "warnings": carve_warnings}
            timed_out = getattr(carved_out, "timed_out", False)
            deadline_hit = getattr(carved_out, "deadline_hit", False)
            scan_complete = getattr(carved_out, "scan_complete", False)
            deadline_expired = options.deadline is not None and options.deadline.expired()
            # Report the size of unique retained wrapped files. HTTP Content-Length
            # describes the response, and discards and duplicates leave no stored bytes.
            paths = {item.get("path") for item in carved_out}
            written = sum_file_sizes(paths)
            if scan_complete:
                sample.set_bytes(read=pcap_bytes)
            sample.set_bytes(written=written)
            if (
                timed_out
                or deadline_hit
                or (deadline_expired and not scan_complete)
                or WARNING_CARVE_TRUNCATED in carve_warnings
                or WARNING_JOB_DEADLINE in carve_warnings
            ):
                sample.mark_partial()
            if timed_out and not deadline_hit and not deadline_expired:
                logger.warning("HTTP carving for %s timed out; results are partial", filename)
                entry["partial_warning"] = WARNING_CARVE_TIMEOUT
            if deadline_expired and WARNING_JOB_DEADLINE not in carve_warnings:
                carve_warnings.append(WARNING_JOB_DEADLINE)
            outcomes["carve"] = entry
            h.done("HTTP carving complete.")
        except CarveError as exc:
            logger.error("HTTP carving failed: %s", exc)
            outcomes.setdefault("carve", {"warning": WARNING_CARVE_FAILED})
            h.done("HTTP carving failed.")
        except Exception as exc:
            logger.error("HTTP carving raised unexpected error: %s", exc)
            outcomes.setdefault("carve", {"warning": WARNING_CARVE_FAILED})
            h.done("HTTP carving failed.")

    jobs = []
    tls_phase = None
    carve_phase = None
    if options.do_zeek and zeek_tables:
        jobs.append((_run_dns, progress.start_phase("DNS Analysis")))
        tls_phase = progress.start_phase("TLS Certificate Analysis")
        jobs.append((_run_tls, tls_phase))
    if features.get("flows"):
        jobs.append((_run_beacon, progress.start_phase("Beaconing ranking")))
    if options.do_carve:
        carve_phase = progress.start_phase("HTTP carving (tshark)")
        jobs.append((_run_carve, carve_phase))

    # One capture read when both stages would otherwise start tshark. Zeek-covered
    # TLS and an already-expired deadline leave the standalone paths in place.
    fused_token = None
    fused_timers_ready = None
    deadline_open = options.deadline is None or not options.deadline.expired()
    if (
        tls_phase is not None
        and carve_phase is not None
        and deadline_open
        and not tls_phase.should_skip()
        and not carve_phase.should_skip()
        and deep_certificate_extraction_reason(zeek_full) is not None
    ):
        # Either worker may launch the child. Start both timers before that read.
        fused_timers_ready = Barrier(2)
        fused_token = activate_fused_session(
            FusedSession(
                str(pcap_path),
                str(carve_run_dir),
                deadline=options.deadline,
                tls_phase=tls_phase,
                carve_phase=carve_phase,
            )
        )

    # Detector outputs are plain dicts. The frames themselves must not be named
    # here: the coverage test weakrefs the full tables and expects them gone
    # once this block releases zeek_full.
    http_out: dict | None = None
    notice_out: dict | None = None
    files_out: dict | None = None
    http_err: Exception | None = None
    notice_err: Exception | None = None
    files_err: Exception | None = None
    if jobs:
        parallel = perf.parallel("post_parse") if len(jobs) > 1 else nullcontext()
        try:
            with parallel, ThreadPoolExecutor(max_workers=len(jobs), thread_name_prefix="analysis") as pool:
                # ThreadPoolExecutor does not copy contextvars. Both stages must see the session.
                try:
                    analysis_futures = [pool.submit(contextvars.copy_context().run, fn, h) for fn, h in jobs]
                except BaseException:
                    # Do not leave one worker waiting if its peer could not be submitted.
                    if fused_timers_ready is not None:
                        fused_timers_ready.abort()
                    raise
                for fut in as_completed(analysis_futures):
                    fut.result()
        finally:
            if fused_token is not None:
                reset_fused_session(fused_token)
            # Copy what the detectors need, then drop the full tables before
            # ATT&CK mapping, metrics and the caller's OSINT/LLM stages.
            # Do not name the frames here. The coverage test weakrefs the full
            # tables and expects them gone once this block releases zeek_full.
            http_out, http_err = _time_detector(
                "http_analysis",
                zeek_full.get("http.log") if zeek_full else None,
                lambda frame: analyze_http(frame, profile=profile),
                partial=bool((zeek_coverage.get("http.log") or {}).get("analysis_truncated")),
            )
            notice_out, notice_err = _time_detector(
                "zeek_notice",
                zeek_full.get("notice.log") if zeek_full else None,
                analyze_notices,
                partial=bool((zeek_coverage.get("notice.log") or {}).get("analysis_truncated")),
            )
            files_out, files_err = _time_detector(
                "zeek_files",
                zeek_full.get("files.log") if zeek_full else None,
                extract_file_hashes,
                partial=bool((zeek_coverage.get("files.log") or {}).get("analysis_truncated")),
            )
            zeek_full = {}
        _emit_heartbeat()
    zeek_full = {}

    # Assemble results in canonical order so stages_run/warnings stay deterministic.
    for name in canonical:
        out = outcomes.get(name)
        if out is None:
            continue
        if "warning" in out:
            warnings.append(out["warning"])
            continue
        if "partial_warning" in out:
            warnings.append(out["partial_warning"])
        stages_run.append(name)
        warnings.extend(out.get("warnings", []))
        if name == "dns_analysis":
            dns_result = out["result"]
        elif name == "tls_certs":
            tls_result = out["result"]
        elif name == "beacon":
            beacon_records = out["result"]
        elif name == "carve":
            carved = out["result"]

    # Zeek-log detectors are not part of the canonical fan-out. Record them after
    # that order is fixed so dns→tls→beacon→carve stays stable.
    if http_err is not None:
        logger.warning("HTTP analysis failed: %s", http_err)
        warnings.append(WARNING_HTTP_ANALYSIS_FAILED)
    elif http_out is not None:
        stages_run.append("http_analysis")
        http_analysis = http_out
        features["http_analysis"] = http_out
        if http_out.get("truncated"):
            warnings.append(WARNING_HTTP_ANALYSIS_TRUNCATED)
    if notice_err is not None:
        logger.warning("Zeek notice analysis failed: %s", notice_err)
        warnings.append(WARNING_ZEEK_NOTICE_FAILED)
    elif notice_out is not None:
        stages_run.append("zeek_notice")
        notice_analysis = notice_out
        features["notice_analysis"] = notice_out
    if files_err is not None:
        logger.warning("Zeek files.log analysis failed: %s", files_err)
        warnings.append(WARNING_ZEEK_FILES_FAILED)
    elif files_out is not None:
        stages_run.append("zeek_files")
        zeek_file_hashes = list(files_out.get("files") or [])
        features["zeek_file_hashes"] = zeek_file_hashes

    # Carve hash-backfill (moved out of the worker so no thread mutates `features`).
    if carved:
        for item in carved:
            sha = item.get("sha256")
            if sha:
                features["artifacts"]["hashes"].append(sha)
        features["artifacts"]["hashes"] = uniq_sorted(features["artifacts"]["hashes"])
    if zeek_file_hashes:
        artifacts = features.setdefault("artifacts", {})
        hashes = list(artifacts.get("hashes") or [])
        for record in zeek_file_hashes:
            for key in ("md5", "sha1", "sha256"):
                digest = str(record.get(key) or "").strip().lower()
                if digest:
                    hashes.append(digest)
        artifacts["hashes"] = uniq_sorted(hashes)

    # Display samples only. http/notice/files detectors live elsewhere; this stamps uids.
    try:
        from app.services.lineage import lineage_from_display_tables

        lineage = lineage_from_display_tables(zeek_tables)
        if lineage:
            features["lineage"] = lineage
    except Exception:
        logger.warning("display-log lineage failed", exc_info=True)

    with perf.stage("attack_mapping"):
        partial_mapping = ATTACKMapper().map_analysis(
            features=features,
            dns_analysis=dns_result,
            tls_analysis=tls_result,
            beacon_results=beacon_records,
        )
    capture_metrics = build_capture_metrics(
        {
            "features": features,
            "__total_pkts": total_pkts,
            "dns_analysis": dns_result,
            "tls_analysis": tls_result,
            "zeek_tables": zeek_tables,
            "zeek_coverage": zeek_coverage,
            "pipeline_warnings": warnings,
        }
    )
    capture_metrics["perf"] = perf.to_block()

    return PipelineResult(
        case_id=case_id,
        analysis_id=None,  # caller writes the Analysis row and fills this in
        packet_count=total_pkts or 0,
        duration_seconds=time.time() - start,
        stages_run=stages_run,
        warnings=warnings,
        dns_analysis=dns_result,
        tls_analysis=tls_result,
        beacon_df_records=beacon_records,
        http_analysis=http_analysis,
        notice_analysis=notice_analysis,
        zeek_file_hashes=zeek_file_hashes,
        features=features,
        zeek_tables=zeek_tables,
        zeek_log_paths=zeek_log_paths,
        carved_items=carved,
        deadline=options.deadline,
        mitre_techniques=[technique.technique_id for technique in partial_mapping.techniques],
        attack_mapping=partial_mapping.to_dict(),
        capture_metrics=capture_metrics,
        timing=perf,
    )
