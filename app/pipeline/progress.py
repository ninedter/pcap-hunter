# app/pipeline/progress.py
"""Headless progress reporting for the pipeline.

The Streamlit UI uses ``app/pipeline/state.PhaseTracker`` (which writes to
``st.session_state``). The API worker uses ``CallbackProgress`` which forwards
events to a plain callable. The pipeline orchestration code accepts either
via the ``Progress`` protocol.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal, Protocol

EventKind = Literal["phase_start", "phase_set", "phase_done", "overall"]
WARNING_JOB_DEADLINE = "job_deadline"


@dataclass(frozen=True)
class JobDeadline:
    """A monotonic wall-clock deadline shared by one worker's stages."""

    expires_at: float

    @classmethod
    def after(cls, seconds: float) -> JobDeadline:
        """Start a budget now, allowing zero for an immediately expired run."""
        return cls(time.monotonic() + max(0.0, float(seconds)))

    def expired(self) -> bool:
        """Whether optional work should stop."""
        return time.monotonic() >= self.expires_at

    def remaining_seconds(self) -> float:
        """Return the nonnegative wall-clock time left for an in-flight call."""
        return max(0.0, self.expires_at - time.monotonic())


class DeadlinePhaseHandle:
    """Forward progress while making a long optional stage notice the deadline."""

    def __init__(self, phase: PhaseHandle, deadline: JobDeadline) -> None:
        self._phase = phase
        self._deadline = deadline

    def set(self, percent: int, message: str = "") -> None:
        self._phase.set(percent, message)

    def done(self, message: str = "Done") -> None:
        self._phase.done(message)

    def should_skip(self) -> bool:
        return self._deadline.expired() or self._phase.should_skip()


@dataclass
class ProgressEvent:
    kind: EventKind
    title: str = ""
    percent: int = 0
    message: str = ""


class PhaseHandle(Protocol):
    """Streamlit-free contract every pipeline stage codes against.

    Stages should annotate with this protocol (``from app.pipeline.progress import
    PhaseHandle``). The concrete Streamlit widget handle lives in
    ``app.pipeline.state.PhaseHandle`` and satisfies it structurally, as does
    ``_CallbackPhaseHandle`` below; ``app.pipeline.state`` itself imports Streamlit
    lazily, so the legacy ``from app.pipeline.state import PhaseHandle`` import path
    also works in headless processes.
    """

    def set(self, percent: int, message: str = "") -> None: ...
    def done(self, message: str = "Done") -> None: ...
    def should_skip(self) -> bool: ...


class Progress(Protocol):
    def start_phase(self, title: str) -> PhaseHandle: ...


class _CallbackPhaseHandle:
    def __init__(self, parent: CallbackProgress, title: str) -> None:
        self._parent = parent
        self._title = title
        self._done = False

    def set(self, percent: int, message: str = "") -> None:
        if self._done:
            return
        self._parent._emit(ProgressEvent("phase_set", self._title, int(percent), message))

    def done(self, message: str = "Done") -> None:
        if self._done:
            return
        self._done = True
        self._parent._emit(ProgressEvent("phase_done", self._title, 100, message))
        self._parent._phase_finished()

    def should_skip(self) -> bool:
        return False


class CallbackProgress:
    """Headless progress reporter that forwards events to a callable."""

    def __init__(self, callback: Callable[[ProgressEvent], None], total_phases: int = 0) -> None:
        self._callback = callback
        self._total = max(total_phases, 0)
        self._done = 0

    def start_phase(self, title: str) -> _CallbackPhaseHandle:
        self._emit(ProgressEvent("phase_start", title=title))
        return _CallbackPhaseHandle(self, title)

    def _emit(self, event: ProgressEvent) -> None:
        self._callback(event)

    def _phase_finished(self) -> None:
        self._done += 1
        if self._total:
            pct = int(min(self._done / self._total, 1.0) * 100)
            self._emit(ProgressEvent("overall", percent=pct))
