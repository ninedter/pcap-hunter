"""The TShark field probe survives a slow host and does not wait twice for a failure."""

import os
import subprocess
import threading

import pytest

from app.pipeline import process_info

_LISTING = b"F\tProcess\tframe.process\tFT_NONE\nF\tFrame\tframe.encap_type\tFT_INT16\n"
_FOUND = frozenset({process_info.NATIVE, process_info.ENCAP})
# Read through getattr so the tests also run, and show their failures, against a module without them.
_FAILED_PROBE_SECONDS = getattr(process_info, "_FAILED_PROBE_SECONDS", 300)
_PROBE_LIMIT = getattr(process_info, "_PROBE_LIMIT", 8)


_STORES = ("_PROBES", "_FOUND_FIELDS", "_FAILED_PROBES")


def _clear_probe_memory():
    process_info._frame_fields.cache_clear()
    for name in _STORES:
        getattr(process_info, name, {}).clear()


@pytest.fixture
def probe(tmp_path, monkeypatch):
    """A fake TShark binary whose ``-G`` queries answer from ``outcomes``, in order."""
    binary = tmp_path / "tshark"
    binary.write_bytes(b"")
    calls = []
    outcomes = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd[-1], kwargs.get("timeout")))
        assert outcomes, f"unexpected TShark query after {calls}"
        outcome = outcomes.pop(0)
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        if outcome == "error":
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, outcome, b"")

    monkeypatch.setattr(process_info.subprocess, "run", fake_run)
    _clear_probe_memory()
    yield str(binary), outcomes, calls
    _clear_probe_memory()


def _pcapng(tmp_path):
    capture = tmp_path / "capture.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(24))
    return str(capture)


def _queries(calls):
    return [query for query, _ in calls]


def test_timeout_on_prefix_query_falls_through_to_full_listing(probe, tmp_path):
    binary, outcomes, calls = probe
    outcomes.extend(["timeout", _LISTING])
    assert process_info.frame_fields(binary) == _FOUND
    assert _queries(calls) == ["fields,frame.", "fields"]
    assert process_info.process_markers(binary, _pcapng(tmp_path)) == ((process_info.NATIVE,), "available")
    assert len(calls) == 2


def test_prefix_query_gets_as_long_as_the_full_listing(probe):
    binary, outcomes, calls = probe
    outcomes.extend(["timeout", "timeout"])
    process_info.frame_fields(binary)
    assert _queries(calls) == ["fields,frame.", "fields"]
    (_, first), (_, full) = calls
    assert first == full >= 15


def test_both_queries_timing_out_is_unsupported_and_not_waited_for_again(probe, tmp_path):
    binary, outcomes, calls = probe
    outcomes.extend(["timeout", "timeout"])
    assert process_info.process_markers(binary, _pcapng(tmp_path)) == ((), "unsupported")
    assert process_info.frame_fields(binary) == frozenset()
    assert process_info.frame_fields(binary) == frozenset()
    assert len(calls) == 2


def test_remembered_failure_expires(probe, monkeypatch):
    binary, outcomes, calls = probe
    clock = [1000.0]
    monkeypatch.setattr(process_info.time, "monotonic", lambda: clock[0])
    outcomes.extend(["timeout", "timeout"])
    assert process_info.frame_fields(binary) == frozenset()
    assert _queries(calls) == ["fields,frame.", "fields"]
    clock[0] += _FAILED_PROBE_SECONDS - 1
    assert process_info.frame_fields(binary) == frozenset()
    assert _queries(calls) == ["fields,frame.", "fields"]
    clock[0] += 1
    outcomes.extend(["error", _LISTING])
    assert process_info.frame_fields(binary) == _FOUND
    assert _queries(calls) == ["fields,frame.", "fields", "fields,frame.", "fields"]


def test_remembered_failures_are_per_binary_and_bounded(probe, tmp_path):
    binary, outcomes, calls = probe
    outcomes.extend(["timeout", "timeout"])
    assert process_info.frame_fields(binary) == frozenset()
    assert process_info.frame_fields(binary) == frozenset()
    assert _queries(calls) == ["fields,frame.", "fields"]
    other = tmp_path / "other-tshark"
    other.write_bytes(b"")
    outcomes.append(_LISTING)
    assert process_info.frame_fields(str(other)) == _FOUND
    assert len(calls) == 3
    for index in range(2 * _PROBE_LIMIT):
        extra = tmp_path / f"tshark-{index}"
        extra.write_bytes(b"")
        outcomes.extend(["timeout", "timeout"])
        assert process_info.frame_fields(str(extra)) == frozenset()
        assert all(len(getattr(process_info, name, {})) <= _PROBE_LIMIT for name in _STORES)
    before = len(calls)
    assert process_info.frame_fields(str(extra)) == frozenset()
    assert len(calls) == before


def test_failure_is_remembered_when_successes_fill_the_cache(probe, tmp_path):
    """Eight successes for one path (successive mtimes), then both queries time out on the ninth: one parse
    (process_markers, then frame_fields) waits for the two queries once, not twice."""
    binary, outcomes, calls = probe
    stamp = os.stat(binary).st_mtime_ns
    for _ in range(_PROBE_LIMIT):
        stamp += 1_000_000_000
        os.utime(binary, ns=(stamp, stamp))
        outcomes.append(_LISTING)
        assert process_info.frame_fields(binary) == _FOUND
    assert len(calls) == _PROBE_LIMIT
    del calls[:]
    stamp += 1_000_000_000
    os.utime(binary, ns=(stamp, stamp))
    outcomes.extend(["timeout", "timeout"])
    assert process_info.process_markers(binary, _pcapng(tmp_path)) == ((), "unsupported")
    assert process_info.frame_fields(binary) == frozenset()
    assert _queries(calls) == ["fields,frame.", "fields"]


def test_success_clears_a_remembered_failure(probe, monkeypatch):
    binary, outcomes, calls = probe
    clock = [1000.0]
    monkeypatch.setattr(process_info.time, "monotonic", lambda: clock[0])
    outcomes.extend(["timeout", "timeout"])
    assert process_info.frame_fields(binary) == frozenset()
    clock[0] += _FAILED_PROBE_SECONDS
    outcomes.extend(["error", _LISTING])
    assert process_info.frame_fields(binary) == _FOUND
    assert not getattr(process_info, "_FAILED_PROBES", {})


def test_overlapping_failure_does_not_hide_fields_a_success_found(probe, tmp_path, monkeypatch):
    """One probe pauses, a second one succeeds, then the first fails: the found fields stand."""
    binary, _, calls = probe
    paused, resume = threading.Event(), threading.Event()

    def fake_run(cmd, **kwargs):
        calls.append((cmd[-1], kwargs.get("timeout")))
        if threading.current_thread().name == "slow-probe":
            paused.set()
            assert resume.wait(5)
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, _LISTING, b"")

    monkeypatch.setattr(process_info.subprocess, "run", fake_run)
    slow_result = []
    slow = threading.Thread(
        target=lambda: slow_result.append(process_info.frame_fields(binary)), name="slow-probe", daemon=True
    )
    slow.start()
    assert paused.wait(5)
    try:
        assert process_info.process_markers(binary, _pcapng(tmp_path)) == ((process_info.NATIVE,), "available")
    finally:
        resume.set()
    slow.join(5)
    assert not slow.is_alive()
    assert slow_result == [frozenset()]
    probed = len(calls)

    assert process_info.process_markers(binary, _pcapng(tmp_path)) == ((process_info.NATIVE,), "available")
    assert process_info.frame_fields(binary) == _FOUND
    assert len(calls) == probed


def test_overlapping_failure_does_not_hide_a_success_after_other_binaries_fail(probe, tmp_path, monkeypatch):
    """A probe pauses, a second one succeeds, eight other binaries fail, then the first probe fails."""
    binary, _, calls = probe
    paused, resume = threading.Event(), threading.Event()

    def fake_run(cmd, **kwargs):
        calls.append((cmd[-1], kwargs.get("timeout")))
        if threading.current_thread().name == "slow-probe":
            paused.set()
            assert resume.wait(5)
            raise subprocess.CalledProcessError(1, cmd)
        if binary not in cmd:
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, _LISTING, b"")

    monkeypatch.setattr(process_info.subprocess, "run", fake_run)
    slow_result = []
    slow = threading.Thread(
        target=lambda: slow_result.append(process_info.frame_fields(binary)), name="slow-probe", daemon=True
    )
    slow.start()
    assert paused.wait(5)
    try:
        assert process_info.process_markers(binary, _pcapng(tmp_path)) == ((process_info.NATIVE,), "available")
        for index in range(_PROBE_LIMIT):
            other = tmp_path / f"failing-{index}" / "tshark"
            other.parent.mkdir()
            other.write_bytes(b"")
            assert process_info.frame_fields(str(other)) == frozenset()
    finally:
        resume.set()
    slow.join(5)
    assert not slow.is_alive()
    assert slow_result == [frozenset()]
    probed = len(calls)

    assert process_info.process_markers(binary, _pcapng(tmp_path)) == ((process_info.NATIVE,), "available")
    assert process_info.frame_fields(binary) == _FOUND
    assert len(calls) == probed


def test_rejected_prefix_form_still_uses_full_listing(probe):
    binary, outcomes, calls = probe
    outcomes.extend(["error", _LISTING])
    assert process_info.frame_fields(binary) == _FOUND
    assert _queries(calls) == ["fields,frame.", "fields"]


def test_both_queries_rejected_returns_empty_without_raising(probe):
    binary, outcomes, calls = probe
    outcomes.extend(["error", "error"])
    assert process_info.frame_fields(binary) == frozenset()
    assert len(calls) == 2
