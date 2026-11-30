"""Independent process-liveness assertions for chart worker integration tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest


def linux_stat_fields(pid: int) -> list[str] | None:
    """Read a real Linux proc stat row, including process state and group."""
    try:
        raw = (Path("/proc") / str(pid) / "stat").read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    rparen = raw.rfind(")")
    assert rparen >= 0
    fields = raw[rparen + 1 :].split()
    assert len(fields) >= 3
    return fields


def assert_process_group_dead(pgid: int) -> None:
    """Assert no live process remains in a POSIX group, ignoring Linux zombies."""
    if os.name != "posix":
        return
    if sys.platform == "linux":
        live_members = []
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit():
                stat = linux_stat_fields(int(entry.name))
                if stat is not None and int(stat[2]) == pgid and stat[0] not in {"Z", "X"}:
                    live_members.append(entry.name)
        assert not live_members, f"process group {pgid} still has live PIDs: {live_members}"
        return
    with pytest.raises(ProcessLookupError):
        os.killpg(pgid, 0)


def assert_pid_dead(pid: int) -> None:
    """Assert a POSIX PID has exited, ignoring an unreaped Linux zombie."""
    if os.name != "posix":
        return
    if sys.platform == "linux":
        stat = linux_stat_fields(pid)
        assert stat is None or stat[0] in {"Z", "X"}, f"PID {pid} is still in state {stat[0]}"
        return
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
