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
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType
from typing import Literal

from app.contracts.perf import JsonValue, perf_block

try:
    import resource
except ImportError:  # Native Windows has no resource module.
    resource = None  # type: ignore[assignment]  # Windows has no replacement module.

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


def child_cpu_seconds() -> float | None:
    """Return accumulated child CPU when OS resource counters are available."""
    if resource is None:
        return None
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
    except (OSError, TypeError, ValueError):
        return None


def sum_file_sizes(paths: Iterable[str | Path | None]) -> int | None:
    """Measure the total file size when each file can be accounted for."""
    total = 0
    for path in paths:
        size = file_size(path)
        if size is None:
            return None
        total += size
    return total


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
        self._cpu0: float | None = None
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
    ) -> Literal[False]:
        if not self._broken:
            try:
                end_cpu = child_cpu_seconds()
                cpu = None if end_cpu is None or self._cpu0 is None else round(max(0.0, end_cpu - self._cpu0), 6)
                self._collector._record(
                    self._name,
                    {
                        "wall_seconds": round(time.perf_counter() - self._wall0, 6),
                        "child_cpu_seconds": cpu,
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
        self._stages: dict[str, dict[str, JsonValue]] = {}
        self._groups: dict[str, dict[str, JsonValue]] = {}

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

    @contextmanager
    def parallel(self, name: str) -> Iterator[None]:
        """Measure one process-wide interval across a complete parallel group."""
        # Register membership even if the aggregate sample fails.
        with self._lock:
            self._groups[name] = {"child_cpu_seconds": None}
        with self.stage(name):
            yield

    def _record(self, name: str, record: dict[str, JsonValue]) -> None:
        with self._lock:
            if name in self._groups:
                self._groups[name] = {"child_cpu_seconds": record["child_cpu_seconds"]}
            else:
                self._stages[name] = record

    def to_block(self) -> dict[str, JsonValue]:
        """Snapshot the versioned stage samples and parallel-group CPU deltas."""
        try:
            with self._lock:
                return perf_block(
                    {name: dict(record) for name, record in self._stages.items()},
                    {name: dict(record) for name, record in self._groups.items()},
                )
        except Exception:
            logger.warning("stage timer could not snapshot samples", exc_info=True)
            return perf_block({}, {})
