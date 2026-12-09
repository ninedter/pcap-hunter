"""Background garbage collection for retention policies."""

from __future__ import annotations

import logging
import os
import pathlib
import shutil
import time
from datetime import UTC, datetime, timedelta

from app import config as C
from app.api.feed import parse_feed_timestamp
from app.api.settings import APISettings
from app.database.case_store import prune_stix_versions
from app.database.repository import CaseRepository
from app.services.paths import DataPaths
from app.utils.retention import carved_ttl_days

logger = logging.getLogger(__name__)


def gc_sweep(
    repo: CaseRepository,
    settings: APISettings,
    uploads_dir: pathlib.Path,
    artifacts_dir: pathlib.Path,
    reports_dir: pathlib.Path | None = None,
) -> dict[str, int]:
    """Run one GC pass. Returns counters for telemetry."""
    if reports_dir is None:
        reports_dir = DataPaths.resolve().reports
    case_ttl = _retention_days("PCAP_HUNTER_CASE_TTL_DAYS", C.CASE_TTL_DAYS_DEFAULT)
    capture_ttl = _retention_days(
        "PCAP_HUNTER_CAPTURE_TTL_DAYS", getattr(settings, "pcap_ttl_days", C.CAPTURE_TTL_DAYS_DEFAULT)
    )
    carved_ttl = carved_ttl_days()
    cases_deleted = 0 if os.getenv("PCAP_HUNTER_PRESERVE_SAVED_DATA") == "1" else _gc_old_cases(repo, case_ttl)
    protected_uploads = _active_capture_entries(repo, uploads_dir) if capture_ttl else None
    pcaps_deleted = _gc_files(uploads_dir, capture_ttl, protected=protected_uploads)
    artifacts_deleted = _gc_files(artifacts_dir, carved_ttl)
    # Cached PDFs are derived artifacts — reaping them is safe because the report
    # route regenerates on demand (cache-miss triggers a fresh render).
    pdfs_deleted = _gc_files(reports_dir, settings.artifact_ttl_days)
    jobs_deleted = _gc_old_jobs(repo, settings.job_ttl_days)
    orphaned_rows_deleted = _gc_orphaned_case_rows(repo)
    stix_versions_pruned = _gc_stix_versions(repo)
    stats = {
        "cases_deleted": cases_deleted,
        "pcaps_deleted": pcaps_deleted,
        "artifacts_deleted": artifacts_deleted,
        "pdfs_deleted": pdfs_deleted,
        "jobs_deleted": jobs_deleted,
        "orphaned_rows_deleted": orphaned_rows_deleted,
        "stix_versions_pruned": stix_versions_pruned,
    }
    logger.info("gc_sweep complete: %s", stats)
    return stats


def _retention_days(env_name: str, default: int) -> int:
    """Read a nonnegative TTL; invalid values fail safe by preserving data."""
    value = os.environ.get(env_name)
    if value is None:
        value = str(default)
    try:
        days = int(value)
    except ValueError:
        days = -1
    if days < 0:
        logger.warning("gc: invalid %s; keeping this data category", env_name)
        return 0
    return days


_CASE_EXPIRY_PREDICATE = """ph_gc_epoch(c.updated_at) < ?
    AND NOT EXISTS (SELECT 1 FROM analyses a WHERE a.case_id=c.id
                    AND (ph_gc_epoch(a.analyzed_at) IS NULL OR ph_gc_epoch(a.analyzed_at) >= ?
                         OR (a.report_updated_at IS NOT NULL
                             AND (ph_gc_epoch(a.report_updated_at) IS NULL
                                  OR ph_gc_epoch(a.report_updated_at) >= ?))))
    AND NOT EXISTS (SELECT 1 FROM notes n WHERE n.case_id=c.id
                    AND (ph_gc_epoch(COALESCE(n.updated_at,n.created_at)) IS NULL
                         OR ph_gc_epoch(COALESCE(n.updated_at,n.created_at)) >= ?))
    AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.case_id=c.id
                    AND j.status IN ('queued','running'))"""


def _gc_old_cases(repo: CaseRepository, ttl_days: int) -> int:
    """Delete expired saved cases after excluding recently active work."""
    if ttl_days <= 0:
        return 0
    cutoff = (datetime.now(UTC) - timedelta(days=ttl_days)).timestamp()
    conn = repo._get_conn()
    try:
        conn.create_function("ph_gc_epoch", 1, _stored_epoch, deterministic=True)
        rows = conn.execute(
            f"SELECT c.id FROM cases c WHERE {_CASE_EXPIRY_PREDICATE}",
            (cutoff, cutoff, cutoff, cutoff),
        ).fetchall()
    finally:
        conn.close()
    if not rows:
        return 0
    # Initialize evidence tables before taking a per-case writer lock. The
    # candidate scan is only an optimization; every decision is rechecked in
    # the same transaction that removes the case and its related rows.
    from app.agents.evidence import EvidenceService

    EvidenceService(repo)
    deleted = 0
    for row in rows:
        conn = repo._get_conn()
        try:
            conn.create_function("ph_gc_epoch", 1, _stored_epoch, deterministic=True)
            conn.execute("BEGIN IMMEDIATE")
            eligible = conn.execute(
                f"SELECT 1 FROM cases c WHERE c.id=? AND {_CASE_EXPIRY_PREDICATE}",
                (row["id"], cutoff, cutoff, cutoff, cutoff),
            ).fetchone()
            if eligible:
                deleted += bool(repo._delete_case_rows(conn, row["id"]))
            conn.commit()
        except Exception:
            conn.rollback()
            logger.exception("gc: failed to delete expired case %s", row["id"])
        finally:
            conn.close()
    return deleted


def _stored_epoch(value: str | None) -> float | None:
    """Normalize offset-aware and legacy local-naive database timestamps."""
    parsed = parse_feed_timestamp(value)
    return parsed.timestamp() if parsed is not None else None


def _active_capture_entries(repo: CaseRepository, uploads_dir: pathlib.Path) -> set[pathlib.Path]:
    """Find top-level upload entries still needed by queued or running jobs."""
    root = uploads_dir.resolve()
    conn = repo._get_conn()
    try:
        rows = conn.execute("SELECT pcap_path FROM jobs WHERE status IN ('queued','running')").fetchall()
    finally:
        conn.close()
    protected: set[pathlib.Path] = set()
    for row in rows:
        if not row["pcap_path"]:
            continue
        try:
            relative = pathlib.Path(row["pcap_path"]).resolve().relative_to(root)
        except (OSError, RuntimeError, ValueError):
            continue
        if relative.parts:
            protected.add(root / relative.parts[0])
    return protected


def _gc_files(dir_path: pathlib.Path, ttl_days: int, *, protected: set[pathlib.Path] | None = None) -> int:
    """Remove expired entries directly under ``dir_path``.

    Handles both loose files (legacy flat layout) and top-level per-run
    directories (carve output now lives in ``data/carved/<run_id>/``).
    Symlinks are skipped so GC never follows a link out of the data dir.
    """
    if ttl_days <= 0 or not dir_path.exists():
        return 0
    cutoff = time.time() - (ttl_days * 86400)
    count = 0
    for entry in dir_path.iterdir():
        try:
            if entry.is_symlink() or (protected and entry.resolve() in protected):
                continue
            if entry.is_file() and entry.stat().st_mtime < cutoff:
                entry.unlink()
                count += 1
            elif entry.is_dir() and entry.stat().st_mtime < cutoff:
                shutil.rmtree(entry, ignore_errors=True)
                count += 1
        except OSError as exc:
            logger.warning("gc: failed to remove %s: %s", entry, exc)
    return count


def _gc_old_jobs(repo: CaseRepository, ttl_days: int) -> int:
    if ttl_days <= 0:
        return 0
    cutoff = (datetime.now() - timedelta(days=ttl_days)).isoformat()
    conn = repo._get_conn()
    try:
        cursor = conn.execute(
            "DELETE FROM jobs WHERE finished_at IS NOT NULL AND finished_at < ?",
            (cutoff,),
        )
        conn.commit()
        return cursor.rowcount or 0
    finally:
        conn.close()


def _gc_orphaned_case_rows(repo: CaseRepository) -> int:
    """Remove rows whose case no longer exists.

    Heals damage from the pre-cascade ``delete_case``, which removed only the
    cases row — its analyses kept serving in the IOC feed forever (the feed
    joins iocs to analyses only). Covers analyses (plus their iocs and notes),
    case-level notes, case_tags, and jobs. ``notes.case_id`` and
    ``jobs.case_id`` are nullable, so those deletes guard with IS NOT NULL to
    leave case-less rows alone.

    Returns:
        Total number of orphaned rows deleted across all tables.
    """
    orphaned_analyses = "SELECT id FROM analyses WHERE case_id NOT IN (SELECT id FROM cases)"
    conn = repo._get_conn()
    try:
        deleted = 0
        # Children of orphaned analyses first, while the subquery still matches.
        deleted += conn.execute(f"DELETE FROM iocs WHERE analysis_id IN ({orphaned_analyses})").rowcount or 0
        deleted += conn.execute(f"DELETE FROM notes WHERE analysis_id IN ({orphaned_analyses})").rowcount or 0
        deleted += conn.execute("DELETE FROM analyses WHERE case_id NOT IN (SELECT id FROM cases)").rowcount or 0
        deleted += (
            conn.execute(
                "DELETE FROM notes WHERE case_id IS NOT NULL AND case_id NOT IN (SELECT id FROM cases)"
            ).rowcount
            or 0
        )
        deleted += conn.execute("DELETE FROM case_tags WHERE case_id NOT IN (SELECT id FROM cases)").rowcount or 0
        deleted += (
            conn.execute(
                "DELETE FROM jobs WHERE case_id IS NOT NULL AND case_id NOT IN (SELECT id FROM cases)"
            ).rowcount
            or 0
        )
        conn.commit()
        if deleted:
            logger.info("gc: reconciled %d orphaned case rows", deleted)
        return deleted
    finally:
        conn.close()


def _gc_stix_versions(repo: CaseRepository) -> int:
    """Remove IOC feed STIX version rows whose indicator no IOC row holds any more.

    Case deletion prunes the indicators it removes. This sweep also covers rows that older
    releases left behind and IOCs dropped when an analysis is saved again.
    """
    conn = repo._get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        pruned = prune_stix_versions(conn)
        conn.commit()
        if pruned:
            logger.info("gc: pruned %d STIX version rows", pruned)
        return pruned
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
