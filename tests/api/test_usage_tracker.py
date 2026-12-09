# tests/api/test_usage_tracker.py
"""Tests for usage tracker."""

from __future__ import annotations

from unittest.mock import MagicMock

from app.api.usage_tracker import UsageTracker


def test_record_increments_count():
    ut = UsageTracker()
    ut.record("k1")
    ut.record("k1")
    ut.record("k2")
    assert ut.get_pending_count("k1") == 2
    assert ut.get_pending_count("k2") == 1


def test_flush_writes_to_repo():
    ut = UsageTracker()
    ut.record("k1")
    ut.record("k1")
    ut.record("k2")

    mock_repo = MagicMock()
    ut.flush(mock_repo)

    # Count and last-used time are one transaction per key.
    assert mock_repo.record_usage.call_count == 2
    mock_repo.increment_usage.assert_not_called()
    mock_repo.touch_key_last_used.assert_not_called()

    # After flush, counts should be zero
    assert ut.get_pending_count("k1") == 0
    assert ut.get_pending_count("k2") == 0


def test_flush_empty_is_noop():
    ut = UsageTracker()
    mock_repo = MagicMock()
    ut.flush(mock_repo)
    mock_repo.record_usage.assert_not_called()


def test_flush_handles_repo_error():
    ut = UsageTracker()
    ut.record("k1")

    mock_repo = MagicMock()
    mock_repo.record_usage.side_effect = Exception("db error")
    # Should not raise
    ut.flush(mock_repo)
    # Failed entries are restored for retry on next flush
    assert ut.get_pending_count("k1") == 1


def test_flush_partial_failure_restores_only_failed():
    """When some keys succeed and others fail, only failed entries are restored."""
    ut = UsageTracker()
    ut.record("ok_key")
    ut.record("bad_key")

    mock_repo = MagicMock()

    def selective_fail(key_id, date_str, count=1, timestamp=None):
        if key_id == "bad_key":
            raise Exception("db error")

    mock_repo.record_usage.side_effect = selective_fail
    ut.flush(mock_repo)

    assert ut.get_pending_count("ok_key") == 0
    assert ut.get_pending_count("bad_key") == 1


def test_pending_count_unknown_key():
    ut = UsageTracker()
    assert ut.get_pending_count("nonexistent") == 0


def test_failed_last_used_write_does_not_double_count(tmp_path, monkeypatch):
    """A last-used failure rolls the count back, and the retry persists the request once."""
    import sqlite3

    from app.api.auth import Scope
    from app.api.key_models import APIKey, generate_api_key
    from app.api.key_repository import KeyRepository

    repo = KeyRepository(db_path=str(tmp_path / "keys.db"))
    _raw, key_hash, key_prefix = generate_api_key()
    key_id = repo.create_key(APIKey(key_hash=key_hash, key_prefix=key_prefix, name="flush", scope=Scope.FEED))
    real_connect = repo._get_conn
    fail = {"last_used": True}

    class _FlakyConnection:
        """Forwards to SQLite, but the last-used UPDATE raises before it runs."""

        def __init__(self, conn):
            self._conn = conn

        def execute(self, sql, params=()):
            text = sql if isinstance(sql, str) else str(sql)
            if fail["last_used"] and text.lstrip().upper().startswith("UPDATE") and "last_used_at" in text:
                raise sqlite3.OperationalError("disk I/O error")
            return self._conn.execute(sql, params)

        def __getattr__(self, name):
            return getattr(self._conn, name)

    def flaky_connect():
        return _FlakyConnection(real_connect())

    monkeypatch.setattr(repo, "_get_conn", flaky_connect)
    tracker = UsageTracker()
    tracker.record(key_id)
    tracker.flush(repo)

    assert tracker.get_pending_count(key_id) == 1
    assert repo.get_key_by_id(key_id).total_requests == 0
    fail["last_used"] = False
    tracker.flush(repo)
    stored = repo.get_key_by_id(key_id)
    assert tracker.get_pending_count(key_id) == 0
    assert stored.total_requests == 1
    assert stored.last_used_at is not None
    assert repo.get_usage(key_id, days=2)[0]["requests"] == 1


def test_retry_across_midnight_credits_each_request_to_its_own_day(tmp_path, monkeypatch):
    """A failed January 1 flush retried on January 2 still counts one request on each day."""
    from datetime import datetime

    from app.api.auth import Scope
    from app.api.key_models import APIKey, generate_api_key
    from app.api.key_repository import KeyRepository

    repo = KeyRepository(db_path=str(tmp_path / "keys.db"))
    _raw, key_hash, key_prefix = generate_api_key()
    key_id = repo.create_key(APIKey(key_hash=key_hash, key_prefix=key_prefix, name="midnight", scope=Scope.FEED))
    now = {"ts": datetime(2026, 1, 1, 12, 0).timestamp()}
    tracker = UsageTracker(clock=lambda: now["ts"])

    tracker.record(key_id)
    with monkeypatch.context() as patch:
        patch.setattr(repo, "record_usage", MagicMock(side_effect=OSError("disk I/O error")))
        tracker.flush(repo)
    assert tracker.get_pending_count(key_id) == 1

    now["ts"] = datetime(2026, 1, 2, 12, 0).timestamp()
    tracker.record(key_id)
    tracker.flush(repo)

    assert tracker.get_pending_count(key_id) == 0
    assert repo.get_key_by_id(key_id).total_requests == 2
    conn = repo._get_conn()
    try:
        days = conn.execute("SELECT date, requests FROM api_key_usage WHERE key_id = ? ORDER BY date", (key_id,))
        assert [tuple(row) for row in days] == [("2026-01-01", 1), ("2026-01-02", 1)]
    finally:
        conn.close()
