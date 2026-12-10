"""Job queue interface and in-process implementation."""

from __future__ import annotations

import asyncio
import json
import logging
import multiprocessing
import os
import socket
import sys
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import partial
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import pandas as pd

from app import config as C
from app.contracts.perf import copy_perf
from app.database.job_store import LEASE_PREFIX, STAGE_DONE, STAGE_SKIPPED, JobLease
from app.database.models import Job, JobKind, JobStatus
from app.database.repository import CaseRepository
from app.pipeline.osint import enrich as osint_enrich
from app.pipeline.progress import WARNING_JOB_DEADLINE, JobDeadline
from app.security.egress import (
    EgressDenied,
    EgressKind,
    EgressPolicy,
    allows,
    llm_endpoint_class,
    new_egress_receipt,
    require_llm_egress,
)
from app.utils.config_manager import usable_stored_provider_key
from app.utils.network_utils import is_public_ip, pick_top_public_ips

if TYPE_CHECKING:
    from app.contracts.analysis import Ja3Evidence
    from app.contracts.llm import CitedReport
    from app.pipeline.runner import PipelineResult

logger = logging.getLogger(__name__)

# Wire-format warning code added by the worker when analysis persistence fails.
WARNING_PERSISTENCE_FAILED = "analysis_persistence_failed"
# Wire-format warning codes for the post-runner stages the worker runs itself.
WARNING_OSINT_NOT_CONFIGURED = "osint_not_configured"
WARNING_OSINT_FAILED = "osint_failed"
WARNING_YARA_FAILED = "yara_failed"
WARNING_LLM_NOT_CONFIGURED = "llm_not_configured"
WARNING_LLM_FAILED = "llm_failed"
WARNING_LLM_SNAPSHOT_MISMATCH = "llm_snapshot_mismatch"
WARNING_LLM_LEGACY_LIVE_SETTINGS = "llm_legacy_live_settings"
WARNING_CLOUD_LLM_BLOCKED = "cloud_llm_blocked_by_egress_policy"
WARNING_RDNS_COVERAGE_LIMITED = "rdns_coverage_limited"
# An environment-supplied provider key was not sent because the configured base URL
# points at a different origin than the one that key was provisioned for.
WARNING_LLM_ENV_KEY_WITHHELD = "llm_env_key_withheld_base_url_changed"
# The LLM stage's own outcome markers, which a report-only retry replaces with its own.
_LLM_STAGE_KEYS = frozenset({"llm", "llm_skipped"})
_LLM_OUTCOME_WARNINGS = frozenset(
    {
        WARNING_LLM_NOT_CONFIGURED,
        WARNING_LLM_FAILED,
        WARNING_LLM_SNAPSHOT_MISMATCH,
        WARNING_LLM_LEGACY_LIVE_SETTINGS,
        WARNING_CLOUD_LLM_BLOCKED,
        WARNING_LLM_ENV_KEY_WITHHELD,
    }
)


# How one report-only retry from before retries kept their own LLM outcome could end, by the warning the
# LLM stage left. Each outcome needs these egress-receipt LLM flags, ``(attempted, blocked)``, where None
# means either. A failed call or exception never sets ``blocked``, and only a provider call sets
# ``attempted``, so a missing configuration or a queued-settings mismatch leaves it false.
_LEGACY_RETRY_OUTCOME_FLAGS: dict[str, tuple[bool | None, bool]] = {
    WARNING_CLOUD_LLM_BLOCKED: (None, True),
    WARNING_LLM_SNAPSHOT_MISMATCH: (False, True),
    WARNING_LLM_NOT_CONFIGURED: (False, False),
    WARNING_LLM_FAILED: (None, False),
    WARNING_JOB_DEADLINE: (None, False),
}


def _legacy_retry_outcomes(
    receipt: Counter[str], copied: Counter[str] | None, attempted: bool | None, blocked: bool | None
) -> set[str]:
    """The outcome warnings one old retry can have ended with, given the analysis warnings it copied.

    ``copied`` is None when they are unknown: then any warning in the receipt
    may be the analysis's, and an outcome is possible wherever its warning is.
    Otherwise the retry's own warnings are the receipt's beyond the copied ones.
    The stage leaves one outcome warning, so another own outcome warning rules
    an outcome out, unless the receipt's flags rule that warning out: the
    receipt's flags win over a warning they contradict. A failed provider call
    (``attempted`` true) and the deadline do not add a warning the copied list
    already holds, so a copied one still allows them.
    """
    allowed = {
        outcome
        for outcome, (want_attempted, want_blocked) in _LEGACY_RETRY_OUTCOME_FLAGS.items()
        if (want_attempted is None or attempted is None or attempted is want_attempted)
        and (blocked is None or blocked is want_blocked)
    }
    if copied is None:
        return {outcome for outcome in allowed if receipt[outcome]}
    own = receipt - copied
    unexplained = {outcome for outcome in allowed if own[outcome]}
    possible: set[str] = set()
    for outcome in allowed:
        if unexplained - {outcome}:
            continue
        unrepeated = outcome == WARNING_JOB_DEADLINE or (outcome == WARNING_LLM_FAILED and attempted is not False)
        if own[outcome] or (unrepeated and copied[outcome]):
            possible.add(outcome)
    return possible


def legacy_report_retry_record(record: dict[str, Any]) -> dict[str, Any]:
    """Judge a report-only retry receipt written before retries kept their own LLM outcome.

    Such a receipt (no ``analysis_stages_run``) copied the analysis's stage list
    and warnings, so its ``llm`` stage and LLM warnings can be the saved report's.
    Only the retry sets the receipt's narrative, so a narrative proves that the
    retry generated the report. Otherwise each analysis snapshot the retry may
    have copied gives the outcomes its own warnings and LLM flags allow (see
    ``_legacy_retry_outcomes``). Only when they all agree on one outcome does the
    retry record it. Otherwise it records no LLM outcome (``undetermined``), so
    the Run queue shows the AI report as not recorded rather than with a reason
    that may be wrong. A deadline in such a receipt is the analysis's when every
    snapshot the retry may have copied holds it, and the retry's own when none
    does. In between, whose it is cannot be told (``deadline_uncertain``): it is
    left out, and nothing is concluded from its absence either, so a scan or an
    enrichment the deadline may have stopped keeps its recorded skip without a
    reason.

    Args:
        record: A ``CaseRepository.job_stage_records`` entry with ``report_attempt``.

    Returns:
        The entry in the current receipt's terms: the analysis's coverage plus
        ``llm`` only when this retry generated the report, and only this
        retry's LLM outcome warning.
    """
    attempt = record["report_attempt"]
    coverage = [stage for stage in record["stages"] if stage not in _LLM_STAGE_KEYS]
    kept = [item for item in record["warnings"] if item not in _LLM_OUTCOME_WARNINGS]
    entry = {"egress_policy": record["egress_policy"]}
    if attempt["narrative"]:
        return entry | {"stages": [*coverage, "llm"], "warnings": kept}
    receipt = Counter(record["warnings"])
    possible: set[str] = set()
    for copied in attempt["copied_warnings"] or [None]:
        inherited = None if copied is None else Counter(copied)
        possible |= _legacy_retry_outcomes(receipt, inherited, attempt["attempted"], attempt["blocked"])
    if len(possible) != 1:
        undetermined = entry | {"stages": coverage, "undetermined": ["llm"]}
        if WARNING_JOB_DEADLINE not in kept:
            return undetermined | {"warnings": kept}
        candidates = attempt["copied_warnings"]
        if candidates and all(copied is not None and WARNING_JOB_DEADLINE in copied for copied in candidates):
            return undetermined | {"warnings": kept}  # The analysis's own deadline.
        without_deadline = [item for item in kept if item != WARNING_JOB_DEADLINE]
        if candidates and all(copied is not None and WARNING_JOB_DEADLINE not in copied for copied in candidates):
            return undetermined | {"warnings": without_deadline}  # This retry's own deadline.
        return undetermined | {"warnings": without_deadline, "deadline_uncertain": True}
    (outcome,) = possible
    return entry | {"stages": coverage, "warnings": kept if outcome in kept else [*kept, outcome]}


# A timed-out libc PTR lookup cannot be cancelled. Keep one bounded pool for
# this worker process and retain its slot until the resolver really exits.
_RDNS_POOL_SIZE = max(1, C.RDNS_MAX_WORKERS)
_rdns_executor = ThreadPoolExecutor(max_workers=_RDNS_POOL_SIZE, thread_name_prefix="rdns-bounded")
_rdns_slots = threading.BoundedSemaphore(_RDNS_POOL_SIZE)

OPENAI_DEFAULT_BASE_URL = "https://api.openai.com/v1"
# LM Studio ignores the key; this non-secret placeholder keeps keyless local use working.
LMSTUDIO_PLACEHOLDER_KEY = "lm-studio"

# Wire-format job error codes written by restart recovery.
ERROR_INTERRUPTED_RESTART = "interrupted_restart"
ERROR_INPUT_MISSING = "input_missing_after_restart"

# A worker refreshes its job's heartbeat on a timer for the whole run, so a
# heartbeat older than STALE_JOB_SECONDS means the worker process is gone, not
# that a long stage (OSINT, LLM) is still in progress.
HEARTBEAT_INTERVAL_SECONDS = 15.0
STALE_JOB_SECONDS = 120
JOB_SWEEP_INTERVAL_SECONDS = 60.0
# Periodic sweep only: (database, job id) -> heartbeat value seen on the previous sweep
# that found the job stale. Heartbeats are wall-clock, so right after a host suspend or
# a clock jump every healthy job looks stale until its worker ticks again; the job is
# failed only when two consecutive sweeps see it stale with an unchanged heartbeat.
_stale_observed: dict[tuple[str, str], str | None] = {}

# One id per server process lifetime. Worker children re-import this module
# under spawn/forkserver, so the dispatching parent always passes its own token
# to the worker explicitly instead of the worker deriving one.
_BOOT_ID = uuid.uuid4().hex[:12]
_process_role = os.environ.get("PCAP_HUNTER_PROCESS_ROLE", "").strip() or "local"


@dataclass(frozen=True)
class JobOwner:
    """Parsed ``role@host:pid:boot`` identity of the process holding a job."""

    role: str
    host: str
    pid: int
    boot_id: str

    @property
    def service(self) -> str:
        """Stable identity across restarts of the same service on the same host."""
        return f"{self.role}@{self.host}"


def set_process_role(role: str) -> None:
    """Name this server process ("web", "api", ...) for job ownership.

    The UI and API containers share a database *and* a pinned hostname, so the
    hostname alone cannot tell a restarted self from the other live service.
    """
    global _process_role
    cleaned = "".join(ch for ch in str(role) if ch.isalnum() or ch in "-_")
    _process_role = cleaned or "local"


def process_owner_token() -> str:
    """Owner token for jobs dispatched by this server process."""
    host = socket.gethostname().replace(":", "_").replace("@", "_") or "unknown"
    return f"{_process_role}@{host}:{os.getpid()}:{_BOOT_ID}"


def parse_owner_token(token: str | None) -> JobOwner | None:
    """Parse a stored owner token; ``None`` for legacy rows and malformed values."""
    if not token or not isinstance(token, str):
        return None
    try:
        service, pid, boot_id = token.rsplit(":", 2)
        role, host = service.split("@", 1)
        return JobOwner(role=role, host=host, pid=int(pid), boot_id=boot_id)
    except ValueError:
        return None


def _pid_alive(pid: int) -> bool:
    """Best-effort liveness probe; unknown answers count as alive (the safe side)."""
    if pid <= 0 or os.name == "nt":
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _is_previous_boot_of(owner: JobOwner, me: JobOwner) -> bool:
    """True when ``owner`` is an earlier, now dead, incarnation of this service."""
    if owner.service != me.service or (owner.pid == me.pid and owner.boot_id == me.boot_id):
        return False
    # Same pid with a different boot id is pid reuse (routine inside a
    # container); otherwise the old process must really be gone.
    return owner.pid == me.pid or not _pid_alive(owner.pid)


def _job_options(job: Job) -> dict[str, Any]:
    try:
        options = json.loads(job.options_json or "{}")
    except (TypeError, ValueError):
        return {}
    return options if isinstance(options, dict) else {}


def _load_osint_keys() -> dict[str, str]:
    """OSINT provider keys for the headless worker: saved config first, env fallback.

    Mirrors the UI seeding in app/ui/config_ui.py (saved ``cfg_*_key`` values,
    ``OTX_KEY``/``VT_KEY``/... env overrides). Empty values are dropped so the
    caller can treat an empty dict as "OSINT not configured".

    Returns:
        Provider key mapping in the shape ``app.pipeline.osint.enrich`` expects.
    """
    saved: dict = {}
    try:
        from app.utils.config_manager import get_config_manager

        saved = get_config_manager().load() or {}
    except Exception:
        logger.info("ConfigManager unavailable; falling back to env keys only")

    def stored_or_env(cfg_key: str, env_name: str) -> str:
        # A legacy 1–7 character secret is unset, so the environment can still win.
        return usable_stored_provider_key(cfg_key, saved.get(cfg_key)) or os.getenv(env_name, "")

    keys = {
        "OTX_KEY": stored_or_env("cfg_otx_key", "OTX_KEY"),
        "VT_KEY": stored_or_env("cfg_vt_key", "VT_KEY"),
        "ABUSEIPDB_KEY": stored_or_env("cfg_abuseipdb_key", "ABUSEIPDB_KEY"),
        "GREYNOISE_KEY": stored_or_env("cfg_greynoise_key", "GREYNOISE_KEY"),
        "SHODAN_KEY": stored_or_env("cfg_shodan_key", "SHODAN_KEY"),
    }
    return {k: v for k, v in keys.items() if v}


@dataclass
class JobSubmission:
    """Inputs needed to enqueue a pipeline run."""

    case_id: str
    pcap_path: str
    options: dict[str, Any] = field(default_factory=dict)
    kind: JobKind = JobKind.ANALYSIS


class JobQueue(ABC):
    """Abstract job queue. Concrete impls: InProcessJobQueue (v1)."""

    @abstractmethod
    def enqueue(self, submission: JobSubmission) -> str:
        """Enqueue a job. Returns the generated job_id."""

    @abstractmethod
    def shutdown(self, wait: bool = True) -> None:
        """Cleanly stop accepting new jobs and optionally wait for in-flight to finish."""


class EvidencePersistenceError(RuntimeError):
    """The job produced data but its evidence receipt was not safely stored."""


class JobKindError(ValueError):
    """Persisted job kind is unknown or conflicts with its trusted options."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code


class QueueFullError(Exception):
    """Raised when the queue's depth cap is exceeded."""


def _sha256_file(path: str) -> str:
    """Streaming SHA-256 of a file (used for Analysis.pcap_hash)."""
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _update_manual_stage(
    repo: CaseRepository,
    job_id: str,
    stage: str,
    *,
    completed: bool = False,
    message: str | None = None,
    outcome: tuple[str, str] | None = None,
) -> None:
    """Publish progress for worker-owned stages that run after ``run_pipeline``.

    Args:
        outcome: ``(stage key, outcome)`` of a completed stage: ``"done"``, ``"skipped"`` or a
            skip reason code. It is stored in the same write as the completion, so the job
            row never counts the stage as complete without saying how it ended.
    """
    if completed and outcome is not None:
        repo.complete_job_stage(job_id, stage, message, outcomes={outcome[0]: outcome[1]})
    elif completed:
        repo.complete_job_stage(job_id, stage, message)
    else:
        repo.update_job_stage(job_id, stage, 5, message)


# Run options that turn pipeline stages off. DNS and TLS analysis read Zeek's logs, so the runner
# skips them with Zeek.
PIPELINE_STAGE_OPTIONS = {
    "pre_count": ("pcap_count",),
    "do_pyshark": ("pyshark_pass",),
    "do_zeek": ("zeek", "dns_analysis", "tls_certs"),
    "do_carve": ("carve",),
}
_PIPELINE_STAGE_KEYS = ("pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve")


def _pipeline_stage_outcomes(result: PipelineResult, opts: dict) -> dict[str, str]:
    """How each of the seven pipeline stages ended, from the result the pipeline just returned.

    A stage in ``stages_run`` ran. Otherwise the reason is the run option that turned it off or
    the stage's own failure warning; the carving stage also records the deadline that stopped
    it before it started. A stage with none of these did not run for a cause the pipeline does
    not name (no flows to rank, no Zeek logs to analyse), so it gets no reason.
    """
    from app.pipeline import runner

    failures = {
        "pcap_count": runner.WARNING_PCAP_COUNT_UNAVAILABLE,
        "pyshark_pass": runner.WARNING_PYSHARK_FAILED,
        "zeek": runner.WARNING_ZEEK_FAILED,
        "dns_analysis": runner.WARNING_DNS_ANALYSIS_FAILED,
        "tls_certs": runner.WARNING_TLS_CERTS_FAILED,
        "beacon": runner.WARNING_BEACON_FAILED,
        "carve": runner.WARNING_CARVE_FAILED,
    }
    disabled = {
        stage for option, stages in PIPELINE_STAGE_OPTIONS.items() if opts.get(option) is False for stage in stages
    }
    ran, warnings = set(result.stages_run), set(result.warnings)
    outcomes: dict[str, str] = {}
    for stage in _PIPELINE_STAGE_KEYS:
        if stage in ran:
            outcomes[stage] = STAGE_DONE
        elif stage in disabled:
            outcomes[stage] = "disabled"
        elif failures[stage] in warnings:
            outcomes[stage] = "failed"
        elif stage == "carve" and WARNING_JOB_DEADLINE in warnings:
            outcomes[stage] = "deadline"
        else:
            outcomes[stage] = STAGE_SKIPPED
    return outcomes


def _container_yara_outcome(result: PipelineResult, opts: dict) -> str:
    """How the scan ended when the isolated capture job ran it, from the result that job returned."""
    if "yara_scan" in result.stages_run:
        return STAGE_DONE
    if WARNING_YARA_FAILED in result.warnings:
        return "failed"
    if opts.get("do_yara", True) is False:
        return "disabled"
    if not result.carved_items:
        return "nothing_to_scan"
    # With the scan on and files to scan, the isolated job skips it only for an expired deadline.
    return "deadline" if "yara_scan_skipped" in result.stages_run else STAGE_SKIPPED


def _blocked_reason(policy: EgressPolicy) -> str:
    """The skip reason for a stage the egress policy blocked."""
    return "offline" if policy == EgressPolicy.OFFLINE else "egress_policy"


def _osint_off_reason(opts: dict, policy: EgressPolicy) -> str | None:
    """Why the run settings keep OSINT enrichment from running, or None when they allow it.

    The policy comes first: run settings store ``osint_enabled`` as "requested and allowed by
    the policy", so a blocked run also reads ``osint_enabled=False``.
    """
    if not allows(policy, EgressKind.OSINT):
        return _blocked_reason(policy)
    return "disabled" if opts.get("osint_enabled") is False else None


def _json_safe_records(value: Any) -> list[dict]:
    """Convert a bounded table-like value to JSON-safe records.

    Basic password cells are dropped here so LLM context and saved Zeek
    tables cannot retain a secret that an alternate Zeek wrapper supplied.
    """
    from app.pipeline.zeek import redact_zeek_record

    if isinstance(value, pd.DataFrame):
        # ``to_json`` normalizes pandas/numpy scalars, timestamps, and NaN.
        records = json.loads(value.to_json(orient="records", date_format="iso"))
    elif isinstance(value, list):
        records = json.loads(json.dumps(value, default=str))
    else:
        return []
    return [redact_zeek_record(row) if isinstance(row, dict) else row for row in records]


def _deadline_reached(result: PipelineResult, on_truncated: Callable[[], None] | None = None) -> bool:
    """Record a warning and notify the stage when the caller stops for the deadline."""
    deadline = result.deadline
    if deadline is None or not deadline.expired():
        return False
    if WARNING_JOB_DEADLINE not in result.warnings:
        result.warnings.append(WARNING_JOB_DEADLINE)
    if on_truncated is not None:
        on_truncated()
    return True


def _skip_expired_stage(repo: CaseRepository, job_id: str, stage: str, outcome: tuple[str, str]) -> None:
    _update_manual_stage(repo, job_id, stage, completed=True, message="Skipped: job deadline reached", outcome=outcome)


def _expired_llm_outcome(opts: dict) -> tuple[str, str]:
    """The AI report's outcome when the deadline passed before it started: a run that asked for none has it off."""
    return "llm", "deadline" if opts.get("llm_enabled") else "disabled"


def _configured_yara_rules() -> str:
    try:
        from app.utils.config_manager import get_config_manager

        return (get_config_manager().load() or {}).get("cfg_yara_rules_dir") or ""
    except Exception:
        logger.info("ConfigManager unavailable; using default YARA rules")
        return ""


def _run_yara_stage(result: PipelineResult, opts: dict, job_id: str, repo: CaseRepository) -> dict | None:
    """Stage 8: YARA over carved files (mirrors app/main.py); returns results, or None when skipped or failed.

    Appends to result.stages_run/warnings and touches the job heartbeat.
    """
    yara_results = None
    _update_manual_stage(repo, job_id, "YARA Scanning")
    if opts.get("do_yara", True) and result.carved_items:
        outcome = STAGE_DONE
        try:
            from app.pipeline.yara_scan import scan_carved_files

            rules_dir = _configured_yara_rules()
            scan_options = {"deadline": result.deadline} if result.deadline is not None else {}
            yara_results = scan_carved_files(
                result.carved_items, rules_dirs=[rules_dir] if rules_dir.strip() else None, **scan_options
            )
            for warning in yara_results.get("warnings", []):
                if warning not in result.warnings:
                    result.warnings.append(warning)
            result.stages_run.append("yara_scan")
        except Exception:
            logger.exception("Job %s: yara stage failed", job_id)
            result.warnings.append(WARNING_YARA_FAILED)
            outcome = "failed"
        _update_manual_stage(
            repo,
            job_id,
            "YARA Scanning",
            completed=True,
            message="YARA scan complete",
            outcome=("yara_scan", outcome),
        )
    else:
        enabled = opts.get("do_yara", True)
        reason = "Skipped — no carved files" if enabled else "Skipped by run settings"
        result.stages_run.append("yara_scan_skipped")
        _update_manual_stage(
            repo,
            job_id,
            "YARA Scanning",
            completed=True,
            message=reason,
            outcome=("yara_scan", "nothing_to_scan" if enabled else "disabled"),
        )
    return yara_results


_EGRESS_RANK = {EgressPolicy.OFFLINE: 0, EgressPolicy.INTEL_ONLY: 1, EgressPolicy.FULL: 2}


def _trusted_egress_ceiling() -> EgressPolicy:
    """Read the current saved policy independently of a queued job's options."""
    from app.services.settings import read_trusted_egress_policy
    from app.utils.config_manager import get_config_manager

    return read_trusted_egress_policy(get_config_manager, default=EgressPolicy.FULL)


def _effective_egress_policy(opts: dict) -> EgressPolicy:
    """Apply the current trusted ceiling to the submitted policy."""
    if opts.get("egress_policy") is not None:
        submitted = EgressPolicy(opts["egress_policy"])
    elif opts.get("_origin") == "streamlit":
        # Pre-policy Streamlit jobs had no selector and allowed cloud reports.
        submitted = EgressPolicy.FULL
    else:
        submitted = EgressPolicy.INTEL_ONLY if opts.get("osint_enabled") is True else EgressPolicy.OFFLINE
    ceiling = _trusted_egress_ceiling()
    return submitted if _EGRESS_RANK[submitted] <= _EGRESS_RANK[ceiling] else ceiling


def _egress_metrics(result: PipelineResult, policy: EgressPolicy) -> dict:
    """Attach run-local egress accounting to existing capture metrics."""
    if result.capture_metrics is None:
        result.capture_metrics = {}
    receipt = result.capture_metrics.setdefault("egress", new_egress_receipt(policy))
    if receipt["policy"] != policy.value:
        receipt.setdefault("initial_policy", receipt["policy"])
        receipt["policy"] = policy.value
    return receipt


def _bounded_rdns(ips: list[str]) -> tuple[dict[str, str], dict[str, int]]:
    """Resolve PTRs within a run cap, timeout breaker and total wall budget."""
    start = time.monotonic()
    memo: dict[str, str | None] = {}
    coverage = {"lookups": 0, "skipped": 0, "cache_hits": 0, "timeouts": 0}
    unique = list(dict.fromkeys(ip for ip in ips if is_public_ip(ip)))
    selected = unique[: C.RDNS_MAX_IPS]
    coverage["skipped"] = len(unique) - len(selected)
    try:
        from app.pipeline.rdns_cache import get_rdns_cache

        cached = get_rdns_cache().get_batch(selected)
    except Exception:
        cached = {}
    answers: dict[str, str] = {}
    consecutive_timeouts = 0
    for index, ip in enumerate(selected):
        if ip in memo:
            hostname = memo[ip]
        elif ip in cached:
            hostname = cached[ip]
            memo[ip] = hostname
            coverage["cache_hits"] += 1
        else:
            remaining = C.RDNS_TOTAL_BUDGET_SECONDS - (time.monotonic() - start)
            if remaining <= 0 or consecutive_timeouts >= C.RDNS_TIMEOUT_BREAKER:
                coverage["skipped"] += len(selected) - index
                break
            slots = _rdns_slots
            if not slots.acquire(blocking=False):
                coverage["skipped"] += len(selected) - index
                break
            try:
                future = _rdns_executor.submit(socket.gethostbyaddr, ip)
            except RuntimeError:
                slots.release()
                coverage["skipped"] += len(selected) - index
                break
            future.add_done_callback(lambda _future, held=slots: held.release())
            coverage["lookups"] += 1
            try:
                hostname = future.result(timeout=min(C.RDNS_LOOKUP_TIMEOUT_SECONDS, remaining))[0]
                consecutive_timeouts = 0
            except FutureTimeoutError:
                future.cancel()
                hostname = None
                coverage["timeouts"] += 1
                consecutive_timeouts += 1
            except (OSError, ValueError):
                hostname = None
                consecutive_timeouts = 0
            memo[ip] = hostname
        if hostname:
            cleaned = str(hostname).strip().rstrip(".")
            if cleaned:
                answers[ip] = cleaned
    new_entries = [(ip, host) for ip, host in answers.items() if ip not in cached]
    if new_entries:
        try:
            get_rdns_cache().set_batch(new_entries)
        except Exception:
            logger.debug("rDNS cache write failed", exc_info=True)
    return answers, coverage


def _run_osint_stage(
    result: PipelineResult,
    opts: dict,
    job_id: str,
    repo: CaseRepository,
    *,
    on_truncated: Callable[[], None] | None = None,
) -> dict:
    """Stage 9: OSINT enrichment + rDNS (mirrors app/main.py); returns osint data, empty when skipped or failed.

    Appends to result.stages_run/warnings and touches the job heartbeat.
    """
    osint_data: dict = {"ips": {}, "domains": {}, "ja3": {}}
    policy = _effective_egress_policy(opts)
    metrics = _egress_metrics(result, policy)
    feats = result.features if isinstance(result.features, dict) else {}
    public_ips = list(dict.fromkeys(ip for ip in feats.get("artifacts", {}).get("ips", []) if is_public_ip(ip)))
    if opts.get("osint_enabled") is False or not allows(policy, EgressKind.OSINT):
        metrics["rdns"]["skipped"] = len(public_ips)
        return osint_data
    _update_manual_stage(repo, job_id, "OSINT enrichment", message="Querying configured reputation providers")
    keys = _load_osint_keys()
    outcome = STAGE_DONE
    if not keys:
        result.warnings.append(WARNING_OSINT_NOT_CONFIGURED)
        outcome = "not_configured"
    else:
        request_counts = metrics["osint_requests"]

        def note_request(provider: str) -> None:
            request_counts[provider] = request_counts.get(provider, 0) + 1

        try:
            arts = dict(feats.get("artifacts", {}))
            configured_top_n = opts.get("osint_top_n")
            top_n = int(C.OSINT_TOP_IPS_DEFAULT if configured_top_n is None else configured_top_n)
            arts["ips"] = (
                pick_top_public_ips(feats, top_n)
                if top_n > 0
                else [ip for ip in arts.get("ips", []) if is_public_ip(ip)]
            )
            if on_truncated is not None and top_n > 0 and len(arts["ips"]) < len(public_ips):
                on_truncated()
            enrich_options = {"deadline": result.deadline} if result.deadline is not None else {}
            osint_data = osint_enrich(
                arts,
                keys,
                dns_analysis=result.dns_analysis or None,
                resolve_ptr=False,
                on_request=note_request,
                **enrich_options,
            )
            osint_data = osint_data if isinstance(osint_data, dict) else {"ips": {}, "domains": {}, "ja3": {}}
            limits = osint_data.get("limits")
            if on_truncated is not None and isinstance(limits, dict) and limits.get("domains_skipped"):
                on_truncated()
            metrics["osint_requests"] = osint_data.get("request_counts") or request_counts
            result.stages_run.append("osint")
        except Exception:
            logger.exception("Job %s: osint stage failed", job_id)
            result.warnings.append(WARNING_OSINT_FAILED)
            outcome = "failed"
    _update_manual_stage(
        repo,
        job_id,
        "OSINT enrichment",
        completed=True,
        message="Provider enrichment complete",
        outcome=("osint", outcome),
    )

    if _deadline_reached(result, on_truncated):
        return osint_data

    # The OSINT helper's own PTR pass is disabled above. This is the only PTR
    # path for a worker run and it shares the policy's OSINT opt-out.
    policy = _effective_egress_policy(opts)
    _egress_metrics(result, policy)
    if not allows(policy, EgressKind.RDNS):
        metrics["rdns"]["skipped"] = len(public_ips)
        return osint_data
    try:
        ranked = pick_top_public_ips(feats, C.RDNS_MAX_IPS)
        selected = list(dict.fromkeys([*ranked, *public_ips]))
        ip_records = osint_data.setdefault("ips", {})
        ptrs, coverage = _bounded_rdns(selected)
        metrics["rdns"] = coverage
        if coverage["skipped"] or coverage["timeouts"]:
            if on_truncated is not None:
                on_truncated()
            result.warnings.append(WARNING_RDNS_COVERAGE_LIMITED)
        for ip, hostname in ptrs.items():
            details = ip_records.get(ip)
            if not isinstance(details, dict):
                details = {}
                ip_records[ip] = details
            details.setdefault("ptr", hostname)
    except Exception:
        logger.exception("Job %s: reverse DNS enrichment failed", job_id)
    return osint_data


def url_origin(value: str) -> tuple[str, str, int | None] | None:
    """(scheme, host, port) a credential is bound to; None if unparseable."""
    try:
        parsed = urlparse(str(value or "").strip())
        port = parsed.port
    except ValueError:
        return None
    if not parsed.scheme or not parsed.hostname:
        return None
    scheme = parsed.scheme.lower()
    if port is None:
        port = {"http": 80, "https": 443}.get(scheme)
    return scheme, parsed.hostname.lower(), port


def default_llm_base_url(provider: str) -> str:
    """The base URL the deployment itself configured for ``provider`` (environment, else built-in).

    Anthropic has no configurable base URL in this application and returns "".
    """
    if provider == "openai":
        return os.getenv("OPENAI_BASE_URL") or OPENAI_DEFAULT_BASE_URL
    if provider == "anthropic":
        return ""
    return os.getenv("LMSTUDIO_BASE_URL") or C.LM_BASE_URL


def _environment_llm_secret(provider: str) -> str:
    if provider == "openai":
        return os.getenv("OPENAI_API_KEY", "").strip()
    if provider == "anthropic":
        return os.getenv("ANTHROPIC_API_KEY", "").strip()
    value = (os.getenv("LMSTUDIO_API_KEY") or C.LM_API_KEY or "").strip()
    return "" if value == LMSTUDIO_PLACEHOLDER_KEY else value


def resolve_llm_api_key(provider: str, base_url: str, stored_key: str | None) -> tuple[str, str | None]:
    """Pick the credential that may be sent to ``base_url``; shared by the worker and model discovery.

    A stored key was saved for its destination (the settings route clears it when the
    base URL moves to another origin) and is used as is. An environment-supplied key
    was provisioned for the deployment's own endpoint, so it is used only when the
    effective base URL has the same origin as the environment-configured (or built-in
    default) base URL of that provider. Otherwise no secret is sent. Anthropic has no
    user-configurable base URL, so its environment key is always eligible. LM Studio
    falls back to its non-secret placeholder so keyless local servers keep working.

    Args:
        provider: ``"lmstudio"``, ``"openai"`` or ``"anthropic"``.
        base_url: Base URL about to be called; blank means the provider default.
        stored_key: Key saved in the settings store for this provider, if any.

    Returns:
        ``(api_key, warning_code)``; the code is ``WARNING_LLM_ENV_KEY_WITHHELD``
        when an environment key existed but was withheld, else ``None``.
    """
    stored = str(stored_key or "").strip()
    fallback = LMSTUDIO_PLACEHOLDER_KEY if provider == "lmstudio" else ""
    if stored:
        return stored, None
    secret = _environment_llm_secret(provider)
    if not secret:
        return fallback, None
    if provider == "anthropic":
        return secret, None
    default_url = default_llm_base_url(provider)
    target = url_origin(str(base_url or "").strip() or default_url)
    if target is not None and target == url_origin(default_url):
        return secret, None
    return fallback, WARNING_LLM_ENV_KEY_WITHHELD


def _withheld_env_key_warning(provider: str, base_url: str, api_key: str) -> str | None:
    """Warning code when the key in use is not the environment key because it was withheld."""
    if api_key and api_key != LMSTUDIO_PLACEHOLDER_KEY:
        return None
    return resolve_llm_api_key(provider, base_url, None)[1]


def _saved_or_env(saved: dict, explicit: set[str], key: str, env_name: str | None, default: Any) -> Any:
    """Resolve one setting: explicit file value, then environment, then default.

    ``ConfigManager.load`` merges ``DEFAULT_CONFIG``, so a truthy default such as
    ``cfg_llm_provider="lmstudio"`` must not count as saved. Membership in
    ``explicit`` (keys actually stored on disk) is the signal — comparing the
    value with the default would hide a user who saved that same value.
    A saved ``False`` or ``""`` still wins over the environment.
    """
    if key in explicit:
        return saved.get(key)
    if env_name is not None and env_name in os.environ:
        return os.environ[env_name]
    return default


def _load_saved_llm_config() -> tuple[dict, set[str]]:
    """Return ``(merged settings, keys written to the config file)``."""
    try:
        from app.utils.config_manager import get_config_manager

        manager = get_config_manager()
        return manager.load() or {}, set(manager.explicit_keys())
    except Exception:
        logger.info("ConfigManager unavailable; falling back to LLM env settings")
        return {}, set()


def _as_unlimited_context(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _load_llm_settings() -> tuple[str, str, str, str, str, int, bool, str]:
    """Load the active provider settings without putting credentials in a job row.

    Precedence for each setting is: value explicitly saved by the user, then the
    environment variable, then the built-in default. ``ConfigManager.load`` merges
    defaults into the dict, so only :meth:`ConfigManager.explicit_keys` counts as saved.

    Returns ``(provider, base_url, api_key, model, language, context_window, unlimited_context, auth_mode)``.
    In subscription mode ``base_url`` and ``api_key`` are blank (the signed-in CLI is used) and ``model`` is
    the optional CLI model, where blank means the CLI default.
    """
    from app.llm import providers as llm_providers

    saved, explicit = _load_saved_llm_config()

    provider = _saved_or_env(saved, explicit, "cfg_llm_provider", "LLM_PROVIDER", C.LLM_PROVIDER_DEFAULT)
    if provider not in llm_providers.PROVIDERS:
        provider = C.LLM_PROVIDER_DEFAULT

    auth_mode = llm_providers.AUTH_API_KEY
    withheld = None
    if provider in (llm_providers.PROVIDER_OPENAI, llm_providers.PROVIDER_ANTHROPIC):
        mode_key = f"cfg_{provider}_auth_mode"
        configured_mode = saved.get(mode_key) if mode_key in explicit else None
        if configured_mode in llm_providers.AUTH_MODES:
            auth_mode = configured_mode

    if auth_mode == llm_providers.AUTH_SUBSCRIPTION:
        base_url = ""
        api_key = ""
        model_key = f"cfg_{provider}_subscription_model"
        model = str(saved.get(model_key) or "") if model_key in explicit else ""
    elif provider == llm_providers.PROVIDER_OPENAI:
        base_url = _saved_or_env(saved, explicit, "cfg_openai_base_url", "OPENAI_BASE_URL", "")
        api_key, withheld = resolve_llm_api_key(
            provider,
            base_url,
            usable_stored_provider_key("cfg_openai_cloud_key", saved.get("cfg_openai_cloud_key")),
        )
        model = _saved_or_env(saved, explicit, "cfg_openai_model", "OPENAI_MODEL", C.OPENAI_MODEL_DEFAULT)
    elif provider == llm_providers.PROVIDER_ANTHROPIC:
        base_url = ""
        api_key, withheld = resolve_llm_api_key(
            provider,
            base_url,
            usable_stored_provider_key("cfg_anthropic_key", saved.get("cfg_anthropic_key")),
        )
        model = _saved_or_env(saved, explicit, "cfg_anthropic_model", "ANTHROPIC_MODEL", C.ANTHROPIC_MODEL_DEFAULT)
    else:
        # default_llm_base_url already applies LMSTUDIO_BASE_URL when the endpoint was not saved.
        base_url = _saved_or_env(saved, explicit, "cfg_llm_endpoint", None, default_llm_base_url(provider))
        api_key, withheld = resolve_llm_api_key(
            provider, base_url, usable_stored_provider_key("cfg_openai_key", saved.get("cfg_openai_key"))
        )
        model = _saved_or_env(saved, explicit, "cfg_llm_model", "LMSTUDIO_MODEL", C.LM_MODEL)
    if withheld:
        logger.warning(
            "The %s environment API key was not used: the configured base URL is not the origin it was "
            "provisioned for. Save a key for that URL in settings.",
            provider,
        )

    language = _saved_or_env(saved, explicit, "cfg_llm_language", "LMSTUDIO_LANGUAGE", C.LM_LANGUAGE)
    from app.llm.context_window import normalize_context_window

    context_window = normalize_context_window(
        _saved_or_env(saved, explicit, "cfg_llm_context_window", "LLM_CONTEXT_WINDOW", C.LLM_CONTEXT_WINDOW_DEFAULT)
    )
    unlimited_context = _as_unlimited_context(
        _saved_or_env(saved, explicit, "cfg_llm_unlimited_context", "LLM_UNLIMITED_CONTEXT", False)
    )
    return provider, base_url, api_key, model, language, context_window, unlimited_context, auth_mode


_LLM_SNAPSHOT_FIELDS = frozenset(
    {
        "_llm_provider",
        "_llm_model",
        "_llm_language",
        "_llm_context_window",
        "_llm_unlimited_context",
        "_llm_auth_mode",
        "_llm_endpoint_identity",
    }
)


def _queued_llm_settings(opts: dict) -> tuple[tuple[str, str, str, str, str, int, bool, str], tuple[str, ...]]:
    """Use enqueued non-secret preferences with current trusted endpoint and credentials.

    Older jobs without a snapshot retain the legacy loader. A partial snapshot
    fails closed, as does a changed endpoint path even when its origin is the same.
    """
    if not _LLM_SNAPSHOT_FIELDS.intersection(opts):
        if opts.get("_llm_snapshot_required"):
            raise ValueError("modern LLM job has no queued settings snapshot")
        return _load_llm_settings(), (WARNING_LLM_LEGACY_LIVE_SETTINGS,)
    if not _LLM_SNAPSHOT_FIELDS.issubset(opts):
        raise ValueError("incomplete queued LLM settings")

    from app.services.settings import CasePolicy, RunSettings, endpoint_identity
    from app.utils.config_manager import get_config_manager

    policy = _effective_egress_policy(opts)
    explicit = {
        "egress_policy": policy.value,
        "osint_enabled": False,
        "llm_enabled": True,
        "llm_provider": opts["_llm_provider"],
        "llm_model": opts["_llm_model"],
        "llm_language": opts["_llm_language"],
        "llm_context_window": opts["_llm_context_window"],
        "llm_unlimited_context": opts["_llm_unlimited_context"],
        "llm_auth_mode": opts["_llm_auth_mode"],
    }
    trusted = RunSettings.resolve(
        explicit=explicit,
        saved=get_config_manager().load_saved(),
        environ=os.environ,
        policy=CasePolicy(policy),
    )
    llm = trusted.llm
    current_identity = endpoint_identity(llm.endpoint) if llm.endpoint else None
    if current_identity != opts["_llm_endpoint_identity"]:
        raise ValueError("queued LLM endpoint changed")
    api_key = llm.api_key or (LMSTUDIO_PLACEHOLDER_KEY if llm.provider == "lmstudio" else "")
    values = (
        llm.provider,
        llm.endpoint,
        api_key,
        llm.model,
        llm.language,
        llm.context_window,
        llm.unlimited_context,
        llm.auth_mode,
    )
    return values, trusted.warnings


def _run_llm_stage(
    result: PipelineResult,
    opts: dict,
    job_id: str,
    repo: CaseRepository,
    osint_data: dict,
    yara_results: dict | None,
    ja3: Ja3Evidence | None = None,
    *,
    on_truncated: Callable[[], None] | None = None,
) -> CitedReport | None:
    """Stage 10: generate the narrative in the worker so browser stops cannot discard it."""
    # API submissions historically did not run an LLM stage; keep that contract
    # unless the caller explicitly opts in (the Streamlit durable-run path does).
    if not opts.get("llm_enabled", False):
        return

    from app.llm import providers as llm_providers

    _update_manual_stage(repo, job_id, "LLM report", message="Generating the saved threat narrative")
    try:
        settings, settings_warnings = _queued_llm_settings(opts)
    except (OSError, ValueError, TypeError):
        logger.warning("Job %s: queued LLM settings no longer match trusted configuration", job_id)
        metrics = _egress_metrics(result, _effective_egress_policy(opts))
        metrics["llm"]["provider"] = opts.get("_llm_provider")
        metrics["llm"]["blocked"] = True
        result.warnings.append(WARNING_LLM_SNAPSHOT_MISMATCH)
        _update_manual_stage(
            repo,
            job_id,
            "LLM report",
            completed=True,
            message="Queued LLM settings unavailable",
            outcome=("llm", "settings_unavailable"),
        )
        return
    for warning in settings_warnings:
        if warning not in result.warnings:
            result.warnings.append(warning)
    provider, base_url, api_key, model, language, context_window, unlimited_context, auth_mode = settings
    policy = _effective_egress_policy(opts)
    metrics = _egress_metrics(result, policy)
    metrics["llm"] = {
        "provider": provider,
        "endpoint_class": llm_endpoint_class(provider, base_url, auth_mode),
        "attempted": False,
        "blocked": False,
    }
    try:
        require_llm_egress(policy, provider, base_url, auth_mode)
    except EgressDenied:
        metrics["llm"]["blocked"] = True
        result.warnings.append(WARNING_CLOUD_LLM_BLOCKED)
        _update_manual_stage(
            repo,
            job_id,
            "LLM report",
            completed=True,
            message="Blocked by egress policy",
            outcome=("llm", _blocked_reason(policy)),
        )
        return
    if auth_mode != llm_providers.AUTH_SUBSCRIPTION:
        # Subscription mode uses the signed-in CLI: no key to withhold, no key or model to require.
        withheld = _withheld_env_key_warning(provider, base_url, api_key)
        if withheld and withheld not in result.warnings:
            logger.warning("Job %s: %s", job_id, withheld)
            result.warnings.append(withheld)
        if provider in (llm_providers.PROVIDER_OPENAI, llm_providers.PROVIDER_ANTHROPIC) and not api_key:
            result.warnings.append(WARNING_LLM_NOT_CONFIGURED)
            _update_manual_stage(repo, job_id, "LLM report", completed=True, outcome=("llm", "not_configured"))
            return
        if not model or (provider == llm_providers.PROVIDER_LMSTUDIO and not base_url):
            result.warnings.append(WARNING_LLM_NOT_CONFIGURED)
            _update_manual_stage(repo, job_id, "LLM report", completed=True, outcome=("llm", "not_configured"))
            return

    # Build the same deterministic post-analysis evidence used by the foreground
    # Streamlit path. Without these rows, background reports received no
    # correlations, flow anomalies, or final OSINT/YARA-aware ATT&CK mapping.
    from app.analysis.correlation import correlate_indicators
    from app.analysis.flow_analysis import detect_flow_asymmetry, detect_port_anomalies
    from app.analysis.visibility import build_capture_metrics
    from app.detectors.profiles import load_detection_profile
    from app.threat_intel.attack_mapping import ATTACKMapper

    flows = result.features.get("flows") or []
    flow_asymmetry = []
    port_anomalies = []
    try:
        if flows:
            profile = load_detection_profile(str(opts.get("detection_profile") or "default"))
            flow_asymmetry = detect_flow_asymmetry(flows, profile=profile)
            port_anomalies = detect_port_anomalies(flows, profile=profile)
    except Exception:
        logger.exception("Job %s: flow post-analysis for LLM context failed", job_id)

    correlations = []
    try:
        correlations = correlate_indicators(
            features=result.features,
            osint=osint_data,
            beacon_df=pd.DataFrame(result.beacon_df_records),
            dns_analysis=result.dns_analysis,
            tls_analysis=result.tls_analysis,
            yara_results=yara_results,
            asymmetry_results=flow_asymmetry,
        )
    except Exception:
        logger.exception("Job %s: correlation analysis for LLM context failed", job_id)

    try:
        result.attack_mapping = (
            ATTACKMapper()
            .map_analysis(
                features=result.features,
                dns_analysis=result.dns_analysis or {},
                tls_analysis=result.tls_analysis or {},
                yara_results=yara_results or {},
                beacon_results=result.beacon_df_records,
                osint=osint_data or {},
            )
            .to_dict()
        )
    except Exception:
        logger.exception("Job %s: ATT&CK mapping for LLM context failed", job_id)

    try:
        previous_metrics = result.capture_metrics or {}
        existing_egress = previous_metrics.get("egress")
        result.capture_metrics = build_capture_metrics(
            {
                "features": result.features,
                "__total_pkts": result.packet_count,
                "dns_analysis": result.dns_analysis,
                "tls_analysis": result.tls_analysis,
                "zeek_tables": result.zeek_tables,
                "yara_results": yara_results,
                "osint": osint_data,
                "correlations": correlations,
                "pipeline_warnings": result.warnings,
            }
        )
        if existing_egress is not None:
            result.capture_metrics["egress"] = existing_egress
        if "findings_omitted" in previous_metrics:
            result.capture_metrics["findings_omitted"] = previous_metrics["findings_omitted"]
        copy_perf(previous_metrics, result.capture_metrics)
    except Exception:
        logger.exception("Job %s: capture metrics for LLM context failed", job_id)

    if ja3 is None:
        from app.pipeline.ja3 import derive_ja3_evidence

        ja3 = derive_ja3_evidence(result.zeek_log_paths)

    context = {
        "features": result.features,
        "osint": osint_data,
        "zeek": {name: _json_safe_records(table) for name, table in result.zeek_tables.items()},
        "beaconing": result.beacon_df_records,
        "carved": result.carved_items,
        "packet_count": result.packet_count,
        "correlations": correlations,
        "dns_analysis": result.dns_analysis,
        "tls_analysis": result.tls_analysis,
        "yara_results": yara_results,
        "flow_asymmetry": flow_asymmetry,
        "port_anomalies": port_anomalies,
        "ja3_analysis": ja3.summary,
        "ja3_coverage": ja3.coverage,
        "attack_mapping": result.attack_mapping,
        "capture_metrics": result.capture_metrics,
        "pipeline_stages": result.stages_run,
        "pipeline_warnings": result.warnings,
        "rdns_map": {
            ip: data["ptr"]
            for ip, data in (osint_data or {}).get("ips", {}).items()
            if isinstance(data, dict) and data.get("ptr")
        },
        "config": {
            "limit_packets": opts.get("pyshark_packet_limit"),
            "do_pyshark": opts.get("do_pyshark", True),
            "do_zeek": opts.get("do_zeek", True),
            "do_carve": opts.get("do_carve", True),
            "pre_count": opts.get("pre_count", True),
            "osint_top_n": opts.get("osint_top_n", C.OSINT_TOP_IPS_DEFAULT),
        },
    }
    stage_message = "No threat narrative generated"
    outcome = "failed"
    cited_report = None
    try:
        report_options = {"deadline_monotonic": result.deadline.expires_at} if result.deadline is not None else {}
        page = None
        if result.analysis_id:
            from app.agents.evidence import EvidenceService

            analysis = repo.get_analysis(result.analysis_id)
            if analysis is None:
                raise RuntimeError("Saved analysis disappeared before LLM synthesis")
            page = EvidenceService(repo).query(
                analysis, "llm-report", kind="evidence", limit=llm_providers.CITED_MAX_RECORDS, order_by_severity=True
            )
        if _deadline_reached(result, on_truncated):
            _skip_expired_stage(repo, job_id, "LLM report")
            return None
        # Evidence retrieval can outlast the policy observed at stage entry.
        policy = _effective_egress_policy(opts)
        _egress_metrics(result, policy)
        require_llm_egress(policy, provider, base_url, auth_mode)
        metrics["llm"]["attempted"] = True
        if page is not None:
            cited_report = llm_providers.synthesize_cited_report(
                provider,
                base_url=base_url,
                api_key=api_key,
                model=model,
                context=context,
                evidence_records=page["items"],
                snapshot_id=page["snapshot_id"],
                language=language,
                context_window_tokens=context_window,
                unlimited_context=unlimited_context,
                auth_mode=auth_mode,
                egress_policy=policy,
                **report_options,
            )
            narrative = cited_report.summary
        else:
            # Legacy direct callers have no saved snapshot to cite.
            narrative = llm_providers.synthesize_report(
                provider,
                base_url=base_url,
                api_key=api_key,
                model=model,
                context=context,
                language=language,
                context_window_tokens=context_window,
                unlimited_context=unlimited_context,
                auth_mode=auth_mode,
                egress_policy=policy,
                **report_options,
            )
        if _deadline_reached(result, on_truncated):
            stage_message = "Skipped: job deadline reached"
            outcome = "deadline"
        elif narrative and not isinstance(narrative, llm_providers.ReportFailure):
            result.summary_narrative = narrative
            if "llm" not in result.stages_run:
                result.stages_run.append("llm")
            stage_message = "Threat narrative saved"
            outcome = STAGE_DONE
        elif WARNING_LLM_FAILED not in result.warnings:
            result.warnings.append(WARNING_LLM_FAILED)
    except EgressDenied:
        metrics["llm"]["blocked"] = True
        result.warnings.append(WARNING_CLOUD_LLM_BLOCKED)
        _update_manual_stage(
            repo,
            job_id,
            "LLM report",
            completed=True,
            message="Blocked by egress policy",
            outcome=("llm", _blocked_reason(policy)),
        )
        return
    except Exception:
        if _deadline_reached(result, on_truncated):
            stage_message = "Skipped: job deadline reached"
            outcome = "deadline"
        else:
            logger.exception("Job %s: LLM stage failed", job_id)
            result.warnings.append(WARNING_LLM_FAILED)
    _update_manual_stage(repo, job_id, "LLM report", completed=True, message=stage_message, outcome=("llm", outcome))
    return cited_report if result.summary_narrative else None


def _persist_analysis(
    result: PipelineResult,
    job: Job,
    pcap_path: str,
    osint_data: dict,
    yara_results: dict | None,
    repo: CaseRepository,
    ja3: Ja3Evidence | None = None,
) -> None:
    """Persist the pipeline result as an Analysis so the case completes and IOCs reach the feed.

    On success sets result.analysis_id; on failure appends WARNING_PERSISTENCE_FAILED.
    """
    # Compatibility wrapper for callers and test patch targets. Persistence
    # failures keep the pipeline result and surface a warning to the job.
    from app.contracts.analysis import FinalizationInput
    from app.pipeline.ja3 import derive_ja3_evidence
    from app.services.analysis import finalize_analysis

    try:
        from app.agents.provenance import capture_provenance

        provenance_options = json.loads(job.options_json or "{}")
        if _LLM_SNAPSHOT_FIELDS.issubset(provenance_options):
            provenance_options = dict(provenance_options)
            provenance_options.update(
                {
                    "llm_provider": provenance_options["_llm_provider"],
                    "llm_model": provenance_options["_llm_model"],
                    "llm_language": provenance_options["_llm_language"],
                    "llm_context_window": provenance_options["_llm_context_window"],
                    "llm_unlimited_context": provenance_options["_llm_unlimited_context"],
                    "llm_auth_mode": provenance_options["_llm_auth_mode"],
                }
            )
        metrics = result.capture_metrics or {}
        perf = metrics.get("perf")
        egress = metrics.get("egress", {})
        if egress.get("capture_execution") == "container":
            capture = result.capture_input
            input_hash = capture.sha256 if capture is not None else ""
            provenance = capture_provenance(
                job,
                provenance_options,
                input_bytes=capture.byte_count if capture is not None else 0,
                staged_rules_sha256=capture.rules_sha256 if capture is not None else None,
            )
            provenance["input_sha256"] = input_hash or None
        else:
            input_hash = _sha256_file(pcap_path)
            provenance = capture_provenance(job, provenance_options)
        provenance["egress"] = egress
        rdns_map = {
            ip: data["ptr"]
            for ip, data in (osint_data or {}).get("ips", {}).items()
            if isinstance(data, dict) and data.get("ptr")
        }
        source = FinalizationInput(
            # Reclaiming a lease after initial persistence must reuse the same
            # analysis row, even if the earlier attempt never finished its report.
            analysis_id=(
                uuid.uuid5(uuid.NAMESPACE_URL, f"pcap-hunter/job/{job.id}/{job.case_id}/{job.submitted_at}").hex
                if (job.owner_token or "").startswith(LEASE_PREFIX)
                else None
            ),
            case_id=job.case_id,
            pcap_path=pcap_path,
            pcap_hash=input_hash,
            packet_count=result.packet_count,
            features=result.features,
            osint=osint_data or {},
            report=result.summary_narrative or "",
            yara_results=yara_results,
            dns_analysis=result.dns_analysis or None,
            tls_analysis=result.tls_analysis or None,
            beacon_records=list(result.beacon_df_records or []),
            zeek_tables={name: _json_safe_records(table) for name, table in (result.zeek_tables or {}).items()},
            zeek_log_paths=dict(result.zeek_log_paths or {}),
            ja3=ja3 if ja3 is not None else derive_ja3_evidence(result.zeek_log_paths),
            carved_items=list(result.carved_items or []),
            stages_run=list(result.stages_run),
            warnings=list(result.warnings),
            duration_seconds=result.duration_seconds,
            provenance=provenance,
            rdns_map=rdns_map,
            detection_profile=str(provenance_options.get("detection_profile") or "default"),
            perf=perf,
        )
        analysis = finalize_analysis(source, repo=repo)
        result.analysis_id = analysis.id
        # The report stage also needs the JA3/JA3S artifacts assembled by finalization.
        result.features = {**result.features, "artifacts": analysis.features["artifacts"]}
        result.attack_mapping = analysis.attack_mapping
        result.capture_metrics = analysis.capture_metrics
        result.warnings = list(analysis.session_artifacts["pipeline_warnings"])
        result.mitre_techniques = [
            item["technique_id"]
            for item in (analysis.attack_mapping or {}).get("techniques", [])
            if isinstance(item, dict) and item.get("technique_id")
        ]
    except Exception:
        logger.exception("Job %s: analysis persistence failed", job.id)
        result.warnings.append(WARNING_PERSISTENCE_FAILED)


def _run_llm_report_job(
    job: Job, options_dict: dict, repo: CaseRepository, deadline: JobDeadline | None = None
) -> None:
    """Regenerate only a persisted analysis report without rerunning packet stages."""
    from app.contracts.analysis import Ja3Evidence
    from app.pipeline.runner import PipelineResult
    from app.services.analysis import update_analysis_report

    analysis_id = options_dict.get("_analysis_id")
    analysis = repo.get_analysis(analysis_id) if analysis_id else None
    if analysis is None:
        raise RuntimeError("The persisted analysis for this report job could not be found.")

    artifacts = analysis.session_artifacts or {}
    analysis_stages = list(artifacts.get("pipeline_stages") or [])
    # The retry's LLM outcome is its own: it starts from the analysis's coverage without the
    # earlier report's stage and warnings, so its receipt never claims a saved report as this attempt.
    result = PipelineResult(
        case_id=analysis.case_id,
        analysis_id=analysis.id,
        packet_count=analysis.packet_count,
        stages_run=[stage for stage in analysis_stages if stage not in _LLM_STAGE_KEYS],
        warnings=[item for item in artifacts.get("pipeline_warnings") or [] if item not in _LLM_OUTCOME_WARNINGS],
        dns_analysis=analysis.dns_analysis or {},
        tls_analysis=analysis.tls_analysis or {},
        beacon_df_records=list(artifacts.get("beacon_records") or []),
        features=analysis.features or {},
        zeek_tables={
            name: pd.DataFrame.from_records(records)
            for name, records in (artifacts.get("zeek_tables") or {}).items()
            if isinstance(records, list)
        },
        zeek_log_paths=dict(artifacts.get("zeek_log_paths") or {}),
        carved_items=list(artifacts.get("carved") or []),
        attack_mapping=analysis.attack_mapping,
        capture_metrics={key: value for key, value in (analysis.capture_metrics or {}).items() if key != "egress"},
        deadline=deadline,
    )
    saved_ja3 = Ja3Evidence(
        records=list(artifacts.get("ja3_records") or []),
        summary=dict(artifacts.get("ja3_analysis") or {}),
        coverage=artifacts.get("ja3_coverage", "unavailable"),
    )
    _egress_metrics(result, _effective_egress_policy(options_dict))
    cited_report = None
    with result.time_optional_stage("llm", enabled=bool(options_dict.get("llm_enabled"))) as mark_partial:
        if _deadline_reached(result, mark_partial):
            _skip_expired_stage(repo, job.id, "LLM report", _expired_llm_outcome(options_dict))
        else:
            cited_report = _run_llm_stage(
                result,
                {**options_dict, "detection_profile": artifacts.get("detection_profile") or "default"},
                job.id,
                repo,
                analysis.osint or {},
                analysis.yara_results,
                saved_ja3,
                on_truncated=mark_partial,
            )
    result.refresh_perf()
    metrics = dict(analysis.capture_metrics or {})
    copy_perf(result.capture_metrics, metrics)
    report_egress = (result.capture_metrics or {}).get("egress")
    if report_egress:
        metrics["report_egress"] = report_egress
        artifacts["report_egress"] = report_egress
    analysis.capture_metrics = metrics
    analysis.session_artifacts = artifacts
    update_analysis_report(
        analysis,
        narrative=result.summary_narrative or "",
        stages=result.stages_run,
        warnings=result.warnings,
        repo=repo,
        cited_report=cited_report,
    )
    # The analysis's own coverage stays separate from this retry's record.
    report_result = {
        "schema_version": 1,
        "kind": JobKind.LLM_REPORT.value,
        **result.to_dict(),
        "analysis_stages_run": analysis_stages,
    }
    if not repo.complete_job(job.id, json.dumps(report_result).encode("utf-8")):
        logger.warning("Report job %s finished after it was already closed; keeping the earlier outcome", job.id)


class _JobHeartbeat:
    """Refresh a job's heartbeat from a timer thread for the whole run.

    Pipeline stages only touch the heartbeat between steps; OSINT lookups and
    LLM synthesis can legitimately run for many minutes without one. A timer
    keeps a live job fresh regardless of what stage it is in, which is what
    lets recovery treat a stale heartbeat as a dead worker.
    """

    def __init__(self, repo: CaseRepository, job_id: str, interval: float | None = None) -> None:
        self._repo = repo
        self._job_id = job_id
        self._interval = HEARTBEAT_INTERVAL_SECONDS if interval is None else interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name=f"job-heartbeat-{job_id}", daemon=True)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                if not self._repo.touch_job_heartbeat(self._job_id):
                    return  # job is terminal or gone; nothing left to keep alive
            except Exception:
                logger.warning("Job %s: heartbeat write failed", self._job_id, exc_info=True)

    def __enter__(self) -> _JobHeartbeat:
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5)


def _worker_run(
    job_id: str,
    db_path: str,
    pcap_path: str,
    options_dict: dict,
    owner_token: str | None = None,
    lease: JobLease | None = None,
    *,
    capture_mode: str | None = None,
) -> None:
    """Top-level worker function (must be picklable for ProcessPoolExecutor).

    Args:
        job_id: Persisted job to run.
        db_path: SQLite database path (a fresh repository is opened here).
        pcap_path: Capture to analyse.
        options_dict: Raw job options.
        owner_token: Identity of the dispatching server process, recorded on
            the job so restart recovery knows whose job this is.
        lease: Execution attempt already claimed by the jobs service.
        capture_mode: Operator setting validated by the dispatcher for this attempt.
    """
    from app.utils.logger import get_logger

    get_logger("app")  # spawn-platform children inherit no handlers

    from app.database.models import JobStatus as JS
    from app.database.repository import CaseRepository as Repo
    from app.pipeline.progress import CallbackProgress, ProgressEvent
    from app.pipeline.runner import PipelineOptions, run_pipeline
    from app.services.capture_job import (
        CaptureConfigurationError,
        capture_execution,
        run_capture_job,
        validate_capture_execution,
    )

    repo = Repo(db_path=db_path, job_lease=lease)

    # A job can be cancelled (or its row removed — the FK pragma is off, so
    # delete_case deletes child job rows explicitly, not via cascade) between
    # enqueue and execution — the submitted future still runs. Abort before
    # burning a worker slot on a dead job.
    job = repo.get_job(job_id)
    if job is None or job.status == JS.CANCELLED:
        logger.info("Job %s gone or cancelled before start; skipping", job_id)
        return

    # CAS flip closes the residual race: a cancel/delete can still land
    # between the guard above and this write. Losing the UPDATE means the
    # job is no longer queued — skip instead of resurrecting it.
    started = repo.touch_job_heartbeat(job_id) if lease else repo.start_job_if_queued(job_id, owner_token=owner_token)
    if not started:
        logger.info("Job %s no longer queued at start; skipping", job_id)
        return

    def _on_event(event: ProgressEvent) -> None:
        if event.kind == "phase_start":
            repo.update_job_stage(job_id, event.title, 0, event.message)
        elif event.kind == "phase_set":
            repo.update_job_stage(job_id, event.title, event.percent, event.message)
        elif event.kind == "phase_done":
            repo.complete_job_stage(job_id, event.title, event.message)

    progress = CallbackProgress(callback=_on_event, total_phases=10)
    options = PipelineOptions(
        **{k: v for k, v in options_dict.items() if k in PipelineOptions.__dataclass_fields__ and k != "deadline"}
    )
    options.deadline = JobDeadline.after(C.JOB_DEADLINE_SECONDS)

    # Terminal writes below are compare-and-set: if recovery (or a cancel)
    # already closed this job, the late outcome is dropped instead of
    # overwriting it.
    with _JobHeartbeat(repo, job_id):
        execution = None
        try:
            if job.kind == JobKind.UNKNOWN:
                raise JobKindError("unknown_job_kind", "Job kind is unknown; resubmit this job.")
            if job.kind == JobKind.SUPPORTING_EXPORT:
                from app.services.export_job import run_export_job

                if lease is None or capture_execution() != "container":
                    raise JobKindError("capture_execution_unavailable", "Isolated export requires the jobs service.")
                run_export_job(repo, job, options_dict)
                return
            # A saved policy may have tightened after enqueue. Apply its
            # independent ceiling before any pipeline or report stage runs.
            options.egress_policy = _effective_egress_policy(options_dict)
            options.osint_enabled = options.osint_enabled and allows(options.egress_policy, EgressKind.OSINT)
            if job.kind == JobKind.LLM_REPORT:
                if options_dict.get("_agent_id") or options_dict.get("_job_type") not in (
                    None,
                    JobKind.LLM_REPORT.value,
                ):
                    raise JobKindError("job_kind_mismatch", "Job kind conflicts with report options.")
                _run_llm_report_job(job, options_dict, repo, options.deadline)
                return
            if job.kind != JobKind.ANALYSIS or options_dict.get("_agent_id") or options_dict.get("_job_type"):
                raise JobKindError("job_kind_mismatch", f"Job kind conflicts with analysis options: {job.kind}")

            from app.pipeline.ja3 import WARNING_JA3_UNAVAILABLE, derive_ja3_evidence
            from app.security.capture_guard import guarded_parser_commands

            # A reused worker can have older environment settings than the dispatcher.
            execution = capture_execution() if capture_mode is None else validate_capture_execution(capture_mode)
            yara_results = None
            if execution == "container":
                result, ja3, yara_results = run_capture_job(
                    pcap_path,
                    job.case_id,
                    options,
                    progress,
                    rules_directory=_configured_yara_rules() if options.do_yara and options.do_carve else "",
                    heartbeat=lambda: repo.touch_job_heartbeat(job_id),
                )
            else:
                logger.warning("Job %s: running in-process capture parsing without container isolation.", job_id)
                with guarded_parser_commands(allow_host_socket=True):
                    result = run_pipeline(
                        pcap_path=pcap_path,
                        case_id=job.case_id,
                        options=options,
                        progress=progress,
                        heartbeat=lambda: repo.touch_job_heartbeat(job_id),
                    )
                ja3 = derive_ja3_evidence(result.zeek_log_paths)
            result.deadline = options.deadline

            opts = options_dict  # raw dict: includes keys PipelineOptions doesn't model (e.g. do_yara)
            # The pipeline's stages report progress from their own threads and only the returned result
            # says how each ended, so their outcomes are recorded here, before any later stage starts.
            pipeline_outcomes = _pipeline_stage_outcomes(result, opts)
            if execution == "container":
                pipeline_outcomes["yara_scan"] = _container_yara_outcome(result, opts)
            repo.record_job_stage_outcomes(job_id, pipeline_outcomes)
            receipt = _egress_metrics(result, options.egress_policy)
            receipt["capture_execution"] = execution
            if execution == "in-process":
                receipt["isolation"] = "none"
                yara_enabled = bool(opts.get("do_yara", True) and result.carved_items)
                with result.time_optional_stage("yara_scan", enabled=yara_enabled) as mark_partial:
                    if _deadline_reached(result, mark_partial):
                        result.stages_run.append("yara_scan_skipped")
                        _skip_expired_stage(
                            repo,
                            job_id,
                            "YARA Scanning",
                            ("yara_scan", "deadline" if opts.get("do_yara", True) else "disabled"),
                        )
                    else:
                        yara_results = _run_yara_stage(result, opts, job_id, repo)
                        if mark_partial is not None and yara_results is not None:
                            from app.pipeline.yara_scan import scan_was_truncated

                            if scan_was_truncated(yara_results):
                                mark_partial()
            elif _deadline_reached(result) and not yara_results:
                if "yara_scan_skipped" not in result.stages_run:
                    result.stages_run.append("yara_scan_skipped")
                # Publishes the skip; the outcome stays the one the isolated job's result gave above.
                yara_outcome = pipeline_outcomes["yara_scan"]
                _skip_expired_stage(
                    repo,
                    job_id,
                    "YARA Scanning",
                    ("yara_scan", yara_outcome),
                )
            osint_off = _osint_off_reason(opts, _effective_egress_policy(opts))
            with result.time_optional_stage("osint", enabled=options.osint_enabled) as mark_partial:
                if _deadline_reached(result, mark_partial):
                    osint_data = {"ips": {}, "domains": {}, "ja3": {}}
                    _skip_expired_stage(repo, job_id, "OSINT enrichment", ("osint", osint_off or "deadline"))
                else:
                    if osint_off is not None:
                        # The stage publishes no progress when the run settings turn it off, so its
                        # outcome is recorded on its own.
                        repo.record_job_stage_outcomes(job_id, {"osint": osint_off})
                    osint_data = _run_osint_stage(result, opts, job_id, repo, on_truncated=mark_partial)
            result.refresh_perf()
            if ja3.coverage == "unavailable" and WARNING_JA3_UNAVAILABLE not in result.warnings:
                result.warnings.append(WARNING_JA3_UNAVAILABLE)
            _persist_analysis(result, job, pcap_path, osint_data, yara_results, repo, ja3)
            if result.analysis_id is None:
                raise EvidencePersistenceError("Evidence persistence did not complete; the job cannot be marked done.")

            cited_report = None
            with result.time_optional_stage("llm", enabled=bool(opts.get("llm_enabled"))) as mark_partial:
                if _deadline_reached(result, mark_partial):
                    _skip_expired_stage(repo, job_id, "LLM report", _expired_llm_outcome(opts))
                else:
                    cited_report = _run_llm_stage(
                        result, opts, job_id, repo, osint_data, yara_results, ja3, on_truncated=mark_partial
                    )
            result.refresh_perf()
            if opts.get("llm_enabled", False):
                from app.services.analysis import update_analysis_report

                analysis = repo.get_analysis(result.analysis_id)
                if analysis is None:
                    raise EvidencePersistenceError("Saved analysis disappeared during report update")
                analysis.capture_metrics = result.capture_metrics
                update_analysis_report(
                    analysis,
                    narrative=result.summary_narrative or "",
                    stages=result.stages_run,
                    warnings=result.warnings,
                    cited_report=cited_report,
                    repo=repo,
                )

            result_blob = json.dumps({"schema_version": 1, "kind": JobKind.ANALYSIS.value, **result.to_dict()}).encode(
                "utf-8"
            )
            if not repo.complete_job(job_id, result_blob):
                logger.warning("Job %s finished after it was already closed; keeping the earlier outcome", job_id)
        except Exception as exc:
            logger.exception("Job %s failed: %s", job_id, exc)
            code = (
                exc.code
                if isinstance(exc, JobKindError)
                else "evidence_persistence_failed"
                if isinstance(exc, EvidencePersistenceError)
                else "capture_execution_unavailable"
                if isinstance(exc, CaptureConfigurationError)
                else "pipeline_error"
            )
            detail = str(exc)[:500]
            if execution == "container" and code == "pipeline_error":
                detail = "Isolated analysis failed. See jobs service logs for details."
            if not repo.fail_job_if_active(job_id, code, detail):
                logger.warning("Job %s failed after it was already closed; keeping the earlier outcome", job_id)


def _mp_context(platform: str | None = None) -> multiprocessing.context.BaseContext:
    """Return an explicit multiprocessing context for worker pools.

    Uses ``forkserver`` on Linux (avoids forking a multi-threaded uvicorn
    process and matches Python 3.14's default) and ``spawn`` elsewhere.
    """
    target = sys.platform if platform is None else platform
    method = "forkserver" if target.startswith("linux") else "spawn"
    try:
        return multiprocessing.get_context(method)
    except ValueError:  # pragma: no cover - platform without forkserver
        return multiprocessing.get_context("spawn")


def build_queued_job(
    submission: JobSubmission, *, owner_token: str | None = None, progress_message: str | None = None
) -> Job:
    """Snapshot run identity at enqueue, leaving credentials for execution time."""
    options = dict(submission.options)
    if options.get("llm_enabled"):
        from app.services.settings import CasePolicy, RunSettings, effective_option_snapshot
        from app.utils.config_manager import get_config_manager

        saved = get_config_manager().load_saved() or {}
        policy = _effective_egress_policy(options)
        effective = RunSettings.resolve(
            explicit=options | {"egress_policy": policy.value},
            saved=saved,
            environ=os.environ,
            policy=CasePolicy(policy),
        )
        options.update(effective_option_snapshot(effective))
        options["_llm_snapshot_required"] = True

    return Job(
        case_id=submission.case_id,
        pcap_path=submission.pcap_path,
        options_json=json.dumps({**options, "schema_version": 1}),
        owner_token=owner_token,
        progress_message=progress_message,
        kind=submission.kind,
    )


class InProcessJobQueue(JobQueue):
    """ProcessPoolExecutor-backed queue using SQLite for state."""

    def __init__(self, repo: CaseRepository, max_workers: int = 2, queue_depth: int = 100) -> None:
        self._repo = repo
        self._queue_depth = queue_depth
        self._max_workers = max_workers
        self._executor = ProcessPoolExecutor(max_workers=max_workers, mp_context=_mp_context())
        self._executor_lock = threading.Lock()
        self._redispatching = False

    def enqueue(self, submission: JobSubmission) -> str:
        active = self._repo.count_active_jobs()
        if active >= self._queue_depth:
            raise QueueFullError(f"queue full ({active}/{self._queue_depth})")

        job = build_queued_job(submission, owner_token=process_owner_token())
        job_id = self._repo.create_job(job)

        self.dispatch(job_id)
        return job_id

    def dispatch(self, job_id: str) -> None:
        """Schedule an already persisted job; atomic worker claim prevents duplicates."""
        job = self._repo.get_job(job_id)
        if job is not None and job.status.value == "queued":
            options = _job_options(job)
            if job.kind == JobKind.UNKNOWN:
                self._repo.fail_job_if_active(job.id, "unknown_job_kind", "Job kind is unknown; resubmit this job.")
                return
            if job.kind == JobKind.AGENT_ANALYSIS:
                if not options.get("_agent_id"):
                    self._repo.fail_job_if_active(job.id, "job_kind_mismatch", "Agent job has no agent principal.")
                    return
                from app.agents.spool import dispatch

                dispatch(job, self._repo)
                return
            if options.get("_agent_id") or (options.get("_job_type") and options.get("_job_type") != job.kind.value):
                self._repo.fail_job_if_active(job.id, "job_kind_mismatch", "Job kind conflicts with its options.")
                return
            task = _worker_run
            if job.kind == JobKind.ANALYSIS:
                from app.services.capture_job import capture_execution

                try:
                    task = partial(_worker_run, capture_mode=capture_execution())
                except ValueError as error:
                    self._repo.fail_job_if_active(job.id, "capture_execution_unavailable", str(error))
                    return
            args = (task, job_id, str(self._repo._db_path), job.pcap_path, options, process_owner_token())
            if self._submit(args, job_id):
                self._redispatch_after_rebuild(job_id)

    def _submit(self, args: tuple, job_id: str) -> bool:
        """Submit to the worker pool, rebuilding it once if it is broken.

        The rebuild and the submission happen under one lock, so a second thread
        can never submit to an executor the first one just shut down.

        Returns:
            True when the pool had to be rebuilt for this submission.
        """
        with self._executor_lock:
            try:
                self._executor.submit(*args)
                return False
            except BrokenProcessPool:
                # A worker that was killed (e.g. out of memory) poisons the whole
                # pool; without a rebuild every later submission would fail.
                logger.warning("Worker pool was broken; rebuilding it before dispatching job %s", job_id)
                self._executor.shutdown(wait=False)
                self._executor = ProcessPoolExecutor(max_workers=self._max_workers, mp_context=_mp_context())
                self._executor.submit(*args)
                return True

    def _redispatch_after_rebuild(self, job_id: str) -> None:
        """Hand this process's still-queued jobs to the rebuilt pool.

        Jobs that were waiting inside the dead pool were dropped with it and
        would otherwise stay ``queued`` until the next restart. A job that is
        submitted twice is harmless: the worker's start is a compare-and-set.
        """
        with self._executor_lock:
            if self._redispatching:
                return  # A nested rebuild is already covered by the pass in progress.
            self._redispatching = True
        try:
            redispatched, failed = redispatch_orphaned_queued_jobs(
                self._repo,
                lambda: self,
                owner_token=process_owner_token(),
                current_owner_only=True,
                skip_job_ids=frozenset({job_id}),
            )
            if redispatched or failed:
                logger.warning(
                    "Worker pool rebuild: re-dispatched %d queued job(s), failed %d without input", redispatched, failed
                )
        except Exception:
            logger.exception("Could not re-dispatch queued jobs after the worker pool was rebuilt")
        finally:
            with self._executor_lock:
                self._redispatching = False

    def shutdown(self, wait: bool = True) -> None:
        self._executor.shutdown(wait=wait)


def recover_stale_running_jobs(
    repo: CaseRepository,
    stale_after_seconds: int = STALE_JOB_SECONDS,
    *,
    owner_token: str | None = None,
    confirm_stale: bool = False,
) -> int:
    """Fail RUNNING jobs whose worker is provably gone. Safe to call at boot and periodically.

    A job is failed with ``interrupted_restart`` when either:

    * it is owned by an earlier incarnation of this same service (same role
      and host, a different boot) — its worker pool died with that process; or
    * its heartbeat is older than ``stale_after_seconds``. Workers refresh the
      heartbeat on a timer, so this means the worker process itself is gone.

    Jobs held by another live service (the UI and API share one database) keep
    a fresh heartbeat and are left alone. Agent jobs are owned by the offline
    launcher and are never touched here.

    Args:
        repo: Shared case repository.
        stale_after_seconds: Heartbeat age that counts as dead.
        owner_token: This process's token; enables the previous-boot rule.
        confirm_stale: Used by the periodic sweep. A stale heartbeat only fails the
            job when the previous sweep also saw it stale with the same heartbeat
            value, so a host suspend or clock jump cannot fail a healthy job whose
            worker has simply not ticked yet. The previous-boot rule stays immediate.

    Returns:
        Number of jobs moved to FAILED by this call.
    """
    me = parse_owner_token(owner_token)
    cutoff = datetime.now() - timedelta(seconds=stale_after_seconds)
    stale_ids = {job.id for job in repo.find_stale_running_jobs(stale_after_seconds=stale_after_seconds)}
    database = str(repo._db_path)
    previously = {key: value for key, value in _stale_observed.items() if key[0] == database}
    if confirm_stale:
        # Only consecutive observations count: forget everything from this database
        # and re-record below what is still stale on this sweep.
        for key in previously:
            _stale_observed.pop(key, None)
    recovered = 0
    for job in repo.list_jobs(statuses=[JobStatus.RUNNING], limit=1000):
        if job.kind == JobKind.AGENT_ANALYSIS or (job.owner_token or "").startswith(LEASE_PREFIX):
            continue  # The agent launcher and leased jobs have separate recovery.

        owner = parse_owner_token(job.owner_token)
        detail = "The service restarted with this job in flight; resubmit the PCAP to retry."
        if me is not None and owner is not None and _is_previous_boot_of(owner, me):
            failed = repo.fail_job_if_active(
                job.id,
                ERROR_INTERRUPTED_RESTART,
                detail,
                from_status=JobStatus.RUNNING,
                owner_token=job.owner_token,
            )
        elif job.id in stale_ids:
            if confirm_stale:
                observed = (database, job.id)
                heartbeat = job.heartbeat_at.isoformat() if job.heartbeat_at else None
                if observed not in previously or previously[observed] != heartbeat:
                    _stale_observed[observed] = heartbeat
                    continue  # first sighting, or the worker ticked in between
            failed = repo.fail_job_if_active(
                job.id, ERROR_INTERRUPTED_RESTART, detail, from_status=JobStatus.RUNNING, stale_before=cutoff
            )
        else:
            continue
        if failed:
            recovered += 1
            logger.warning("Recovered interrupted running job %s -> failed", job.id)
    return recovered


def _job_input_available(repo: CaseRepository, job: Job, options: dict[str, Any]) -> bool:
    """Whether a queued job still has what it needs to run."""
    if job.kind == JobKind.SUPPORTING_EXPORT:
        return True  # The export worker checks the bound analysis and returns lineage errors.
    if job.kind == JobKind.LLM_REPORT:
        analysis_id = options.get("_analysis_id")
        return bool(analysis_id) and repo.analysis_exists(str(analysis_id))
    try:
        return bool(job.pcap_path) and os.path.isfile(job.pcap_path)
    except OSError:
        return False


def redispatch_orphaned_queued_jobs(
    repo: CaseRepository,
    get_queue: Callable[[], JobQueue],
    *,
    owner_token: str | None = None,
    current_owner_only: bool = False,
    skip_job_ids: frozenset[str] = frozenset(),
) -> tuple[int, int]:
    """Re-dispatch QUEUED jobs that lost their dispatcher in a restart. Call at boot.

    The in-process worker pool is not durable: jobs still waiting in it when
    the process died stay ``queued`` in the database with nothing left to run
    them. This adopts the rows that belonged to an earlier incarnation of this
    service (and legacy rows with no recorded owner), re-dispatches those whose
    input still exists, and fails the rest with ``input_missing_after_restart``.

    Rows queued by another service, by a live sibling process, or by the agent
    launcher are left alone. Adoption is a compare-and-set on the owner column
    and the worker's start is a compare-and-set on the status, so two processes
    booting together cannot run the same job twice.

    Args:
        repo: Shared case repository.
        get_queue: Lazy queue accessor; only called when something needs dispatch.
        owner_token: This process's token (defaults to ``process_owner_token()``).
        current_owner_only: Instead of adopting earlier incarnations' rows, re-dispatch
            only the rows this very process queued. Used after a worker-pool rebuild,
            when the jobs waiting in the dead pool were dropped with it.
        skip_job_ids: Jobs the caller has already dispatched itself.

    Returns:
        ``(redispatched, failed_missing_input)`` counts.
    """
    token = owner_token or process_owner_token()
    me = parse_owner_token(token)
    redispatched = failed = 0
    # Oldest first so recovered work keeps its submission order.
    for job in reversed(repo.list_jobs(statuses=[JobStatus.QUEUED], limit=1000)):
        options = _job_options(job)
        if job.kind == JobKind.AGENT_ANALYSIS or job.id in skip_job_ids:
            continue
        owner = parse_owner_token(job.owner_token)
        if current_owner_only:
            if job.owner_token != token:
                continue  # only this process's pool was rebuilt
        elif job.owner_token and (owner is None or me is None or not _is_previous_boot_of(owner, me)):
            continue  # this boot's own work, another service's, or a live sibling's
        if not _job_input_available(repo, job, options):
            if repo.fail_job_if_active(
                job.id,
                ERROR_INPUT_MISSING,
                "The service restarted before this job started and its input is no longer available; "
                "resubmit the PCAP to retry.",
                from_status=JobStatus.QUEUED,
            ):
                failed += 1
                logger.warning("Queued job %s lost its input across a restart -> failed", job.id)
            continue
        if not current_owner_only and not repo.claim_queued_job(job.id, token, expected_owner=job.owner_token):
            continue  # another booting process adopted it first
        try:
            get_queue().dispatch(job.id)
        except Exception:
            logger.exception("Could not re-dispatch queued job %s after restart", job.id)
            continue
        redispatched += 1
        logger.info("Re-dispatched queued job %s after restart", job.id)
    return redispatched, failed


def recover_jobs_at_boot(
    repo: CaseRepository,
    get_queue: Callable[[], JobQueue],
    *,
    role: str,
    stale_after_seconds: int = STALE_JOB_SECONDS,
) -> dict[str, int]:
    """Boot-time job recovery for a server process.

    Args:
        repo: Shared case repository.
        get_queue: Lazy queue accessor (the pool is only created if needed).
        role: Service name for job ownership, e.g. ``"web"`` or ``"api"``.
        stale_after_seconds: Heartbeat age that counts as dead.

    Returns:
        Counters: ``failed_running``, ``redispatched``, ``failed_missing_input``.
    """
    set_process_role(role)
    token = process_owner_token()
    failed_running = recover_stale_running_jobs(repo, stale_after_seconds, owner_token=token)
    redispatched, failed_inputs = redispatch_orphaned_queued_jobs(repo, get_queue, owner_token=token)
    stats = {"failed_running": failed_running, "redispatched": redispatched, "failed_missing_input": failed_inputs}
    if any(stats.values()):
        logger.warning("Job recovery at startup: %s", stats)
    return stats


async def job_sweep_loop(
    repo: CaseRepository,
    *,
    interval_seconds: float = JOB_SWEEP_INTERVAL_SECONDS,
    stale_after_seconds: int = STALE_JOB_SECONDS,
) -> None:
    """Periodically fail RUNNING jobs whose worker died while the service stayed up.

    The boot sweep alone misses a job interrupted moments before a fast
    restart (its heartbeat still looks fresh) and any worker killed mid-run.
    """
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await asyncio.to_thread(
                recover_stale_running_jobs,
                repo,
                stale_after_seconds,
                owner_token=process_owner_token(),
                confirm_stale=True,
            )
        except Exception:
            logger.exception("Periodic job sweep failed")


def cancel_queued_job(repo: CaseRepository, job_id: str) -> bool:
    """Cancel a job that is still in QUEUED state. Returns True if cancelled.

    Compare-and-set: the conditional UPDATE in the repo makes this race-free
    against the worker's RUNNING flip — missing or non-queued jobs return False.
    """
    return repo.cancel_job_if_queued(job_id)
