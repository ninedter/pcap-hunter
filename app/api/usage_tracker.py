"""In-memory usage tracker with periodic DB flush."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import date

logger = logging.getLogger(__name__)


class UsageTracker:
    """Accumulates per-key request counts in memory.

    Call record() on each successful API request.
    Call flush() periodically (every 60s) to persist to the database.
    Call flush() on shutdown to avoid losing the last batch.
    """

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        """Create an empty tracker.

        Args:
            clock: Unix-time source. Each request is credited to the local day it arrived.
        """
        self._clock = clock
        # (key id, YYYY-MM-DD) -> requests. The day is fixed when the request is
        # recorded, so a flush retried after midnight still credits the right day.
        self._counts: dict[tuple[str, str], int] = {}
        self._last_used: dict[str, float] = {}
        self._lock = threading.Lock()

    def record(self, key_id: str) -> None:
        """Record a successful API request for a key.

        Args:
            key_id: The API key identifier.
        """
        now = self._clock()
        day = date.fromtimestamp(now).isoformat()
        with self._lock:
            self._counts[(key_id, day)] = self._counts.get((key_id, day), 0) + 1
            self._last_used[key_id] = max(now, self._last_used.get(key_id, now))

    def flush(self, key_repo) -> None:
        """Flush accumulated counts to the database.

        Each key and day commits its count and ``last_used_at`` in one
        transaction. On failure that transaction is rolled back and the entry
        is restored under its original day, so the next flush retries the same
        unit instead of counting it twice or on a later day.

        Args:
            key_repo: KeyRepository instance for DB writes.
        """
        with self._lock:
            counts = dict(self._counts)
            last_used = dict(self._last_used)
            self._counts.clear()
            self._last_used.clear()

        if not counts:
            return

        failed_counts: dict[tuple[str, str], int] = {}
        failed_last_used: dict[str, float] = {}

        for (key_id, day), count in counts.items():
            try:
                key_repo.record_usage(key_id, day, count, last_used.get(key_id))
            except Exception:
                logger.warning("Failed to flush usage for key %s on %s", key_id, day, exc_info=True)
                failed_counts[(key_id, day)] = count
                if key_id in last_used:
                    failed_last_used[key_id] = last_used[key_id]

        # Restore failed entries so they are retried on the next flush
        if failed_counts:
            with self._lock:
                for entry, count in failed_counts.items():
                    self._counts[entry] = self._counts.get(entry, 0) + count
                for key_id, ts in failed_last_used.items():
                    existing = self._last_used.get(key_id)
                    if existing is None or existing < ts:
                        self._last_used[key_id] = ts

    def get_pending_count(self, key_id: str) -> int:
        """Get unflushed request count for a key (for testing/debugging)."""
        with self._lock:
            return sum(count for (pending_key, _day), count in self._counts.items() if pending_key == key_id)
