"""API settings loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from app import config as C

_DEFAULT_CGROUP_DIR = Path("/sys/fs/cgroup")


def _available_host_cpus() -> int:
    """Return usable CPU count for this process, respecting affinity when available."""
    if hasattr(os, "process_cpu_count"):
        count = os.process_cpu_count()
        if count and count > 0:
            return count
    if hasattr(os, "sched_getaffinity"):
        try:
            affinity = os.sched_getaffinity(0)
            if affinity:
                return len(affinity)
        except OSError:
            pass
    return os.cpu_count() or 2


def _read_cgroup_cpu_quota(cgroup_dir: Path) -> int | None:
    """Parse cgroup v2 ``cpu.max`` (``"<quota> <period>"`` or ``"max <period>"``)."""
    try:
        raw = (cgroup_dir / "cpu.max").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    parts = raw.split()
    if len(parts) < 2 or parts[0] == "max":
        return None
    try:
        quota = int(parts[0])
        period = int(parts[1])
    except ValueError:
        return None
    if quota <= 0 or period <= 0:
        return None
    return max(1, quota // period)


def _read_cgroup_memory_limit(cgroup_dir: Path) -> int | None:
    """Parse cgroup v2 ``memory.max`` (limit in bytes, or ``"max"`` for unlimited)."""
    try:
        raw = (cgroup_dir / "memory.max").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw or raw == "max":
        return None
    try:
        limit = int(raw)
    except ValueError:
        return None
    return limit if limit > 0 else None


def default_worker_count(
    *,
    cgroup_dir: Path | str = _DEFAULT_CGROUP_DIR,
    memory_budget_bytes: int | None = None,
) -> int:
    """Compute default worker pool size from effective CPU quota and memory limit.

    Reads cgroup v2 ``cpu.max`` and ``memory.max`` so containerized deployments
    do not size worker pools off the host's core count and OOM. Falls back to
    process/host CPU count when no cgroup quota is set. Always returns at least 1.

    Args:
        cgroup_dir: Path to the cgroup v2 directory (defaults to ``/sys/fs/cgroup``).
        memory_budget_bytes: Per-worker memory budget in bytes (defaults to
            ``app.config.WORKER_MEMORY_BUDGET_BYTES``).

    Returns:
        Recommended number of concurrent worker processes (>= 1).
    """
    cg_path = Path(cgroup_dir)
    host_cpus = _available_host_cpus()
    quota_cpus = _read_cgroup_cpu_quota(cg_path)
    effective_cpus = min(host_cpus, quota_cpus) if quota_cpus is not None else host_cpus
    workers = max(1, effective_cpus // 2)

    budget = C.WORKER_MEMORY_BUDGET_BYTES if memory_budget_bytes is None else memory_budget_bytes
    mem_limit = _read_cgroup_memory_limit(cg_path)
    if mem_limit is not None and budget > 0:
        mem_cap = max(1, mem_limit // budget)
        workers = min(workers, mem_cap)

    return max(1, workers)


class NoKeysConfiguredError(RuntimeError):
    """Raised when no auth keys exist (neither env vars nor DB keys)."""


# The v3 workbench has no key-management screen (Settings -> API access is
# read-only), so the only supported recovery is the bootstrap env var followed
# by the admin endpoint. See docs/API.md "Managing keys".
FULL_SCOPE_RECOVERY_HINT = (
    "Recover by setting the PCAP_HUNTER_API_KEY environment variable and restarting the API service, "
    "then use that key to create a full-scope database key with POST /api/v1/admin/keys "
    '(body: {"name": "...", "scope": "full"}).'
)


@dataclass(frozen=True)
class APISettings:
    main_key: str | None
    feed_key: str | None
    host: str
    port: int
    workers: int
    queue_depth: int
    max_pcap_bytes: int
    upload_timeout_seconds: int
    pcap_ttl_days: int
    artifact_ttl_days: int
    job_ttl_days: int
    require_https: bool
    cors_origins: list[str]

    @classmethod
    def from_env(cls) -> "APISettings":
        main = os.environ.get("PCAP_HUNTER_API_KEY") or None
        feed = os.environ.get("PCAP_HUNTER_FEED_KEY") or None
        # Env-var keys are optional when DB-backed keys exist.
        # The app checks for at least one auth source at startup.

        workers_env = os.environ.get("PCAP_HUNTER_API_WORKERS")
        workers = max(1, int(workers_env)) if workers_env else default_worker_count()
        return cls(
            main_key=main,
            feed_key=feed,
            host=os.environ.get("PCAP_HUNTER_API_HOST", "127.0.0.1"),
            port=int(os.environ.get("PCAP_HUNTER_API_PORT", "8000")),
            workers=workers,
            queue_depth=int(os.environ.get("PCAP_HUNTER_API_QUEUE_DEPTH", "100")),
            max_pcap_bytes=int(os.environ.get("PCAP_HUNTER_API_MAX_PCAP_BYTES", str(2 * 1024**3))),
            upload_timeout_seconds=int(os.environ.get("PCAP_HUNTER_API_UPLOAD_TIMEOUT_SEC", "600")),
            pcap_ttl_days=int(os.environ.get("PCAP_HUNTER_API_PCAP_TTL_DAYS", "7")),
            artifact_ttl_days=int(os.environ.get("PCAP_HUNTER_API_ARTIFACT_TTL_DAYS", "30")),
            job_ttl_days=int(os.environ.get("PCAP_HUNTER_API_JOB_TTL_DAYS", "30")),
            require_https=os.environ.get("PCAP_HUNTER_API_REQUIRE_HTTPS", "false").lower() == "true",
            cors_origins=[
                o.strip() for o in os.environ.get("PCAP_HUNTER_API_CORS_ORIGINS", "").split(",") if o.strip()
            ],
        )
