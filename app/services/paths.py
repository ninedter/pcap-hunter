"""Canonical locations for application-owned, writable data.

This module is stdlib-only so the host subscription bridge can use it without
installing the application's Python dependencies.
"""

from __future__ import annotations

import os
import re
import sqlite3
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

_PROJECT_DATA = Path(__file__).resolve().parents[2] / "data"
_RUN_ID = re.compile(r"[_A-Za-z0-9][_A-Za-z0-9.-]{0,127}\Z")


class DataRootMigrationRequired(RuntimeError):
    """An old database has data that would disappear behind a changed data root."""


def _child(root: Path, name: str) -> Path:
    """Return an app-created child, rejecting an existing symlink escape."""
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"{name} resolves outside the configured data root: {path}")
    return path


def _override(environ: Mapping[str, str], key: str, fallback: Path) -> Path:
    value = environ.get(key)
    return Path(value).expanduser().resolve() if value else fallback


def _leaf(parent: Path, name: str) -> Path:
    """Resolve the parent while retaining the final component for no-follow opens."""
    resolved_parent = parent.resolve()
    if not resolved_parent.is_relative_to(parent):
        raise ValueError(f"{name} parent resolves outside the configured data root")
    return resolved_parent / name


def _override_leaf(environ: Mapping[str, str], key: str, fallback: Path) -> Path:
    value = environ.get(key)
    if not value:
        return fallback
    path = Path(value).expanduser()
    return path.parent.resolve() / path.name


def _has_rows(path: Path, tables: tuple[str, ...]) -> bool:
    """Inspect a database read-only; errors are surfaced, never treated as empty."""
    if not path.exists():
        return False
    uri = f"file:{quote(str(path))}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        present = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        return any(
            conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is not None
            for table in tables
            if table in present
        )


@dataclass(frozen=True)
class DataPaths:
    """Resolved paths used by the app; explicit external overrides remain external."""

    root: Path
    cases_db: Path
    api_keys_db: Path
    uploads: Path
    zeek: Path
    carved: Path
    reports: Path
    osint_cache_db: Path
    rdns_cache_db: Path
    yara_rules: Path
    agent_spool: Path
    agent_input: Path
    agent_output: Path
    subscription_bridge_token: Path

    @classmethod
    def resolve(cls, *, root: Path | None = None, environ: Mapping[str, str] | None = None) -> DataPaths:
        """Resolve the data root and all established per-path environment overrides.

        Args:
            root: Explicit data root for this resolution. Overrides the environment.
            environ: Environment snapshot; defaults to the current process environment.

        Returns:
            Normalized paths without creating files or directories.
        """
        env = os.environ if environ is None else environ
        selected_root = Path(root) if root is not None else Path(env.get("PCAP_HUNTER_DATA_DIR") or "data")
        selected_root = selected_root.expanduser().resolve()
        db_override = env.get("PCAP_HUNTER_API_DB_PATH")
        shared_db = Path(db_override).expanduser().resolve() if db_override else None
        spool = _override(env, "PCAP_HUNTER_AGENT_SPOOL", _child(selected_root, "agent-spool"))
        reports = _override(
            env,
            "PCAP_HUNTER_API_REPORTS_DIR",
            _override(env, "PCAP_HUNTER_REPORTS_DIR", _child(selected_root, "reports")),
        )
        return cls(
            root=selected_root,
            cases_db=shared_db or _child(selected_root, "cases.db"),
            api_keys_db=shared_db or _child(selected_root, "api_keys.db"),
            uploads=_override(env, "PCAP_HUNTER_API_UPLOADS_DIR", _child(selected_root, "api_uploads")),
            zeek=_child(selected_root, "zeek"),
            carved=_override(env, "PCAP_HUNTER_API_ARTIFACTS_DIR", _child(selected_root, "carved")),
            reports=reports,
            osint_cache_db=_child(selected_root, "osint_cache.db"),
            rdns_cache_db=_child(selected_root, "rdns_cache.db"),
            yara_rules=_child(selected_root, "yara_rules"),
            agent_spool=spool,
            agent_input=_override(env, "PCAP_HUNTER_AGENT_INPUT", _child(spool, "inbox")),
            agent_output=_override(env, "PCAP_HUNTER_AGENT_OUTPUT", _child(spool, "results")),
            subscription_bridge_token=_override_leaf(
                env,
                "PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE",
                _leaf(selected_root, ".subscription-bridge-token"),
            ),
        )

    def zeek_run(self, run_id: str) -> Path:
        """Private Zeek directory for one path-safe run identifier."""
        return self._run_child(self.zeek, run_id)

    def carved_run(self, run_id: str) -> Path:
        """Private carve directory for one path-safe run identifier."""
        return self._run_child(self.carved, run_id)

    @staticmethod
    def _run_child(base: Path, run_id: str) -> Path:
        if not _RUN_ID.fullmatch(run_id) or run_id in {".", ".."}:
            raise ValueError("run_id must be a path-safe name")
        path = (base / run_id).resolve()
        if not path.is_relative_to(base):
            raise ValueError("run_id resolves outside its run directory")
        return path

    def assert_safe_database_locations(self, *, legacy_root: Path | None = None) -> None:
        """Stop startup before a custom root hides populated legacy databases.

        Copy databases with SQLite backup while all writers are stopped. Merely
        copying a live database file can lose rows held in its WAL sidecar.
        """
        previous_roots = (
            [Path(legacy_root).resolve()]
            if legacy_root is not None
            else list(dict.fromkeys((Path(_PROJECT_DATA).resolve(), (Path.cwd() / "data").resolve())))
        )
        for previous in previous_roots:
            if previous == self.root:
                continue
            for name, target, tables in (
                ("cases.db", self.cases_db, ("cases", "analyses", "jobs")),
                ("api_keys.db", self.api_keys_db, ("api_keys",)),
                ("osint_cache.db", self.osint_cache_db, ("osint_cache",)),
                ("rdns_cache.db", self.rdns_cache_db, ("rdns_cache",)),
            ):
                old = previous / name
                if old.resolve() == target or not target.is_relative_to(self.root):
                    # PCAP_HUNTER_API_DB_PATH explicitly selects an external/combined DB.
                    continue
                try:
                    old_has_data = _has_rows(old, tables)
                    target_has_data = _has_rows(target, tables)
                except sqlite3.DatabaseError as exc:
                    raise DataRootMigrationRequired(
                        f"Cannot inspect database path during data-root migration: {exc}"
                    ) from exc
                if old_has_data and not target_has_data:
                    raise DataRootMigrationRequired(
                        f"PCAP_HUNTER_DATA_DIR points to {self.root}, but existing data is in {old}; "
                        f"{target} has no matching history. Stop all writers, copy with SQLite backup, "
                        "then restart. Include WAL/SHM when taking the pre-migration snapshot."
                    )

    def legacy_locations(self, *, legacy_root: Path | None = None) -> dict[str, Path]:
        """Report existing old writable directories for a deliberate migration."""
        previous_roots = (
            [Path(legacy_root).resolve()]
            if legacy_root is not None
            else list(dict.fromkeys((Path(_PROJECT_DATA).resolve(), (Path.cwd() / "data").resolve())))
        )
        candidates = {"uploads": "api_uploads", "zeek": "zeek", "carved": "carved", "reports": "reports"}
        found: dict[str, Path] = {}
        for previous in previous_roots:
            for label, name in candidates.items():
                path = (previous / name).resolve()
                if not path.exists() or path == getattr(self, label):
                    continue
                key = f"cwd_{label}" if label in found and found[label] != path else label
                found[key] = path
        return found
