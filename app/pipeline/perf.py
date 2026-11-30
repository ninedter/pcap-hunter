"""Cheap per-stage timing that cannot fail a pipeline run.

Each sample records wall time, the ``RUSAGE_CHILDREN`` user+system delta, the
process peak RSS, byte counts the caller already knows, and whether a deadline
or a cap truncated the stage.

``ru_maxrss`` is bytes on macOS and kibibytes on Linux. Samples store bytes.
Peak RSS is a high-water mark, so a later stage's value includes earlier
stages. Child CPU is process-wide: stages that run together each record the
delta across their own interval, and those numbers overlap. Do not add them.
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from pathlib import Path
from types import TracebackType

from app.contracts.perf import PERF_SCHEMA_VERSION, STAGE_ORDER

try:
    import resource
except ImportError:  # Native Windows has no resource module.
    resource = None

logger = logging.getLogger(__name__)


def rss_to_bytes(ru_maxrss: int, platform_name: str | None = None) -> int:
    """Convert one ``ru_maxrss`` reading to bytes.

    Args:
        ru_maxrss: Value returned by ``resource.getrusage``.
        platform_name: ``sys.platform`` name. ``darwin`` is already bytes.
            Every other platform is treated as POSIX kibibytes.

    Returns:
        The same high-water mark in bytes.
    """
    if isinstance(ru_maxrss, bool):
        raise ValueError("ru_maxrss must be a nonnegative integer")
    value = int(ru_maxrss)
    if value < 0:
        raise ValueError("ru_maxrss must be a nonnegative integer")
    name = sys.platform if platform_name is None else platform_name
    if name == "darwin":
        return value
    return value * 1024


def normalize_peak_rss(self_maxrss: int, child_maxrss: int, platform_name: str) -> int:
    """Return the larger of the process and child high-water marks, in bytes.

    Args:
        self_maxrss: ``RUSAGE_SELF.ru_maxrss``.
        child_maxrss: ``RUSAGE_CHILDREN.ru_maxrss``.
        platform_name: Platform whose unit ``ru_maxrss`` uses.

    Returns:
        Peak resident set in bytes.
    """
    return max(
        rss_to_bytes(self_maxrss, platform_name=platform_name),
        rss_to_bytes(child_maxrss, platform_name=platform_name),
    )


def child_cpu_seconds() -> float:
    """Return accumulated child CPU, or zero without OS resource counters."""
    if resource is None:
        return 0.0
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return float(usage.ru_utime) + float(usage.ru_stime)


def peak_rss_bytes() -> int | None:
    """Return the RSS high-water mark in bytes if the OS provides it."""
    if resource is None:
        return None
    self_usage = resource.getrusage(resource.RUSAGE_SELF)
    child_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return normalize_peak_rss(self_usage.ru_maxrss, child_usage.ru_maxrss, sys.platform)


def file_size(path: str | Path | None) -> int | None:
    """Return a file's size, or None when it cannot be stated.

    Args:
        path: File path the caller already holds. Nothing is created.
    """
    if not path:
        return None
    try:
        return Path(path).stat().st_size
    except OSError:
        return None


def sum_file_sizes(paths: object) -> int | None:
    """Sum sizes that can be stated. None when no path could be stated.

    Args:
        paths: Iterable of path strings. A string, non-iterable, or missing file is skipped.
    """
    if isinstance(paths, (str, bytes)) or not hasattr(paths, "__iter__"):
        return None
    total = 0
    seen = False
    for path in paths:  # type: ignore[union-attr]
        size = file_size(path)
        if size is None:
            continue
        total += size
        seen = True
    return total if seen else None


class _Sample:
    """Handle a stage uses to flag truncation and known byte counts."""

    def __init__(self, *, bytes_read: int | None, bytes_written: int | None) -> None:
        self.bytes_read = bytes_read
        self.bytes_written = bytes_written
        self.partial = False

    def mark_partial(self) -> None:
        """Record that a deadline or a cap truncated this stage."""
        self.partial = True

    def set_bytes(self, *, read: int | None = None, written: int | None = None) -> None:
        """Record byte counts the stage already computed.

        Args:
            read: Bytes read, when the stage knows them.
            written: Bytes written, when the stage knows them.
        """
        try:
            if read is not None:
                self.bytes_read = _nonnegative_int(read)
            if written is not None:
                self.bytes_written = _nonnegative_int(written)
        except (TypeError, ValueError):
            logger.warning("stage timer could not record byte counts", exc_info=True)


def _nonnegative_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("byte count must be an integer")
    if value < 0:
        raise ValueError("byte count must be nonnegative")
    return value


class _StageTimer:
    """Time one stage. Enter and exit never raise."""

    def __init__(
        self,
        collector: PerfCollector,
        name: str,
        *,
        bytes_read: int | None,
        bytes_written: int | None,
    ) -> None:
        self._collector = collector
        self._name = name
        self._sample = _Sample(bytes_read=bytes_read, bytes_written=bytes_written)
        self._wall0 = 0.0
        self._cpu0 = 0.0
        self._broken = False

    def __enter__(self) -> _Sample:
        try:
            self._wall0 = time.perf_counter()
            self._cpu0 = child_cpu_seconds()
        except Exception:
            logger.warning("stage timer failed to start for %s", self._name, exc_info=True)
            self._broken = True
        return self._sample

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> bool:
        if not self._broken:
            try:
                cpu = child_cpu_seconds() - self._cpu0
                if cpu < 0:
                    cpu = 0.0
                self._collector._record(
                    self._name,
                    {
                        "wall_seconds": round(time.perf_counter() - self._wall0, 6),
                        "child_cpu_seconds": round(cpu, 6),
                        "peak_rss_bytes": peak_rss_bytes(),
                        "bytes_read": self._sample.bytes_read,
                        "bytes_written": self._sample.bytes_written,
                        "partial": self._sample.partial,
                    },
                )
            except Exception:
                logger.warning("stage timer failed to record %s", self._name, exc_info=True)
        return False


class PerfCollector:
    """Collect stage samples for one pipeline run."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stages: dict[str, dict[str, object]] = {}

    def stage(
        self,
        name: str,
        *,
        bytes_read: int | None = None,
        bytes_written: int | None = None,
    ) -> _StageTimer:
        """Start a sample for ``name``.

        Args:
            name: Stable stage id, matching ``stages_run`` where the stage has one.
            bytes_read: Bytes the stage reads, when that is already known.
            bytes_written: Bytes the stage writes, when that is already known.

        Returns:
            A context manager. Its sample accepts ``mark_partial`` and ``set_bytes``.
        """
        return _StageTimer(self, name, bytes_read=bytes_read, bytes_written=bytes_written)

    def _record(self, name: str, record: dict[str, object]) -> None:
        with self._lock:
            self._stages[name] = record

    def to_block(self) -> dict[str, object]:
        """Return the versioned perf block. This does not raise.

        Returns:
            ``{"schema_version", "stages"}``. Stage order is canonical.
        """
        try:
            with self._lock:
                stages = {name: dict(record) for name, record in self._stages.items()}
        except Exception:
            logger.warning("stage timer could not snapshot samples", exc_info=True)
            stages = {}
        ordered = {name: stages[name] for name in STAGE_ORDER if name in stages}
        for name in sorted(stages):
            if name not in ordered:
                ordered[name] = stages[name]
        return {"schema_version": PERF_SCHEMA_VERSION, "stages": ordered}
