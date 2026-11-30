"""Shared SQLite connection policy for persistent stores and disposable caches."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def connect_sqlite(
    path: Path | str, *, row_factory: bool = True, check_same_thread: bool = True, timeout_seconds: float = 30.0
) -> sqlite3.Connection:
    """Open a WAL connection with consistent timeout and row options."""
    conn = sqlite3.connect(str(path), timeout=timeout_seconds, check_same_thread=check_same_thread)
    if row_factory:
        conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError as exc:
        # A second starter may hold the schema write lock while enabling WAL.
        # BEGIN IMMEDIATE in the migration runner will wait for that starter.
        if "locked" not in str(exc).lower():
            conn.close()
            raise
    return conn
