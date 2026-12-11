"""Shared SQLite connection policy for persistent stores and disposable caches."""

from __future__ import annotations

import sqlite3
from contextlib import suppress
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


class ThreadConnection:
    """Close a thread-local connection when its thread's local storage is released.

    A ``sqlite3.Connection`` sits in a reference cycle, so a connection dropped
    with a finished thread keeps its file descriptors until a full cyclic
    collection, which a long-running process may not run for a long time. This
    holder is outside that cycle: when the thread ends, its last reference goes
    at once and it closes the connection. Closing an already closed connection
    does nothing.
    """

    __slots__ = ("conn",)

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def __del__(self) -> None:
        # At interpreter shutdown the connection may already be gone.
        with suppress(Exception):
            self.conn.close()
