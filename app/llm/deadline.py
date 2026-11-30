"""Absolute wall-clock bounds for blocking HTTP response consumption."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import TypeVar

T = TypeVar("T")


class ReportFailure(str):
    """Displayable model error that must not be saved as generated report content."""


def call_until_deadline(
    call: Callable[[], T],
    deadline_monotonic: float | None,
    *,
    close: Callable[[], object] | None = None,
    name: str = "llm-deadline",
) -> T:
    """Return a call's result only if it finishes before the job deadline.

    Socket read timeouts reset when response bytes arrive. Run the blocking
    call in a daemon thread so the job can abandon a slow response at its
    absolute deadline, then close its private client or session.
    """
    if deadline_monotonic is None:
        return call()
    remaining = deadline_monotonic - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Job deadline reached before the LLM call")

    done = threading.Event()
    outcome: list[tuple[bool, T | BaseException]] = []

    def consume() -> None:
        try:
            outcome.append((True, call()))
        except BaseException as exc:
            outcome.append((False, exc))
        finally:
            done.set()

    threading.Thread(target=consume, name=f"{name}-call", daemon=True).start()
    finished = done.wait(max(0.0, deadline_monotonic - time.monotonic()))
    if not finished or time.monotonic() >= deadline_monotonic:
        if close is not None:
            threading.Thread(target=close, name=f"{name}-close", daemon=True).start()
        raise TimeoutError("Job deadline reached while consuming the LLM response")

    succeeded, value = outcome[0]
    if not succeeded:
        raise value
    return value
