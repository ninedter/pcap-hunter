"""Local workbench comparison of endpoint captures in the same case."""

from threading import BoundedSemaphore
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException

from app.analysis.capture_pairs import compare_capture_processes
from app.api.deps import get_repo
from app.contracts.ui import UiModel
from app.services.lineage import LineageError

router = APIRouter(prefix="/api/ui", tags=["process connections"])
_slots = BoundedSemaphore(2)


class CaptureSocket(UiModel):
    ip: str
    port: int


class CaptureOwner(UiModel):
    pid: int
    name: str | None
    start_time: str | None
    section: int | None
    interface: int | None


class FramePair(UiModel):
    left: CaptureOwner | None
    right: CaptureOwner | None
    left_frame: int
    right_frame: int
    left_uncertain: bool
    right_uncertain: bool


class SocketPair(UiModel):
    transport: Literal["TCP", "UDP"]
    endpoints: list[CaptureSocket]
    left_local: Literal[0, 1] | None
    local_basis: Literal["direction", "prominence"] | None
    matched: int
    paired: int
    examples: list[FramePair]
    examples_total: int


class UiCapturePairs(UiModel):
    left_sha256: str
    right_sha256: str
    paired_total: int
    rows: list[SocketPair]
    total: int
    matched: int
    partial: bool
    clock_window_seconds: float


@router.get("/cases/{case_id}/process-connections", response_model=UiCapturePairs)
def process_connections(case_id: str, left_id: str, right_id: str, repo=Depends(get_repo)):
    if not _slots.acquire(blocking=False):
        raise HTTPException(429, "Another comparison is running. Try again shortly.")
    try:
        pair = []
        for aid in (left_id, right_id):
            analysis = repo.get_analysis(aid)
            if analysis is None or analysis.case_id != case_id:
                raise HTTPException(404, "Capture analysis not found in this case.")
            pair.append(analysis)
        return compare_capture_processes(*pair)
    except LineageError as exc:
        detail = exc.detail
        if detail == "capture_not_exportable":
            detail = "The original capture is unavailable. Reimport the endpoint captures into one case."
        raise HTTPException(exc.status_code, detail) from exc
    finally:
        _slots.release()
