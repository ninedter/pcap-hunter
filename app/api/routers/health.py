"""Health and readiness endpoints — no auth required."""

from __future__ import annotations

import logging
import shutil
from contextlib import closing

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_repo

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@router.get("/readyz")
def readyz(repo=Depends(get_repo)) -> dict:
    failures: list[str] = []

    # DB check
    try:
        with closing(repo._get_conn()) as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        logger.exception("Readiness database check failed")
        failures.append("db_unavailable")

    # Disk space check (>= 1 GiB free)
    try:
        usage = shutil.disk_usage(str(repo._db_path.parent))
        if usage.free < 1024**3:
            logger.warning("Readiness disk check: %d bytes free", usage.free)
            failures.append("disk_low")
    except Exception:
        logger.exception("Readiness disk check failed")
        failures.append("disk_unavailable")

    if failures:
        raise HTTPException(status_code=503, detail={"checks_failed": failures})
    return {"status": "ready"}
