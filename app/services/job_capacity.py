"""Worker capacity based on available CPU and the container memory budget."""

from __future__ import annotations

import os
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


def configured_worker_count() -> int:
    """Apply the same worker limit in embedded and external configurations."""
    workers_env = os.environ.get("PCAP_HUNTER_API_WORKERS")
    return max(1, int(workers_env)) if workers_env else default_worker_count()
