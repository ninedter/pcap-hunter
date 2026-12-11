"""The TShark field probe survives a slow host and does not wait twice for a failure."""

import subprocess

import pytest

from app.pipeline import process_info

_LISTING = b"F\tProcess\tframe.process\tFT_NONE\nF\tFrame\tframe.encap_type\tFT_INT16\n"


@pytest.fixture
def probe(tmp_path, monkeypatch):
    """A fake TShark binary whose ``-G`` queries answer from ``outcomes``, in order."""
    binary = tmp_path / "tshark"
    binary.write_bytes(b"")
    calls = []
    outcomes = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd[-1], kwargs.get("timeout")))
        outcome = outcomes.pop(0)
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        if outcome == "error":
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, outcome, b"")

    monkeypatch.setattr(process_info.subprocess, "run", fake_run)
    process_info._frame_fields.cache_clear()
    process_info._FAILED_PROBES.clear()
    yield str(binary), outcomes, calls
    process_info._frame_fields.cache_clear()
    process_info._FAILED_PROBES.clear()


def _pcapng(tmp_path):
    capture = tmp_path / "capture.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(24))
    return str(capture)


def test_timeout_on_prefix_query_falls_through_to_full_listing(probe, tmp_path):
    binary, outcomes, calls = probe
    outcomes.extend(["timeout", _LISTING])
    assert process_info.frame_fields(binary) == frozenset({process_info.NATIVE, process_info.ENCAP})
    assert [query for query, _ in calls] == ["fields,frame.", "fields"]
    assert process_info.process_markers(binary, _pcapng(tmp_path)) == ((process_info.NATIVE,), "available")
    assert len(calls) == 2


def test_prefix_query_gets_as_long_as_the_full_listing(probe):
    binary, outcomes, calls = probe
    outcomes.extend(["timeout", "timeout"])
    process_info.frame_fields(binary)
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
    clock[0] += process_info._FAILED_PROBE_SECONDS - 1
    assert process_info.frame_fields(binary) == frozenset()
    assert len(calls) == 2
    clock[0] += 2
    outcomes.extend(["error", _LISTING])
    assert process_info.frame_fields(binary) == frozenset({process_info.NATIVE, process_info.ENCAP})
    assert len(calls) == 4


def test_remembered_failures_are_per_binary_and_bounded(probe, tmp_path):
    binary, outcomes, calls = probe
    outcomes.extend(["timeout", "timeout"])
    assert process_info.frame_fields(binary) == frozenset()
    other = tmp_path / "other-tshark"
    other.write_bytes(b"")
    outcomes.append(_LISTING)
    assert process_info.frame_fields(str(other)) == frozenset({process_info.NATIVE, process_info.ENCAP})
    assert len(calls) == 3
    for index in range(2 * process_info._FAILED_PROBE_LIMIT):
        extra = tmp_path / f"tshark-{index}"
        extra.write_bytes(b"")
        outcomes.extend(["timeout", "timeout"])
        assert process_info.frame_fields(str(extra)) == frozenset()
        assert len(process_info._FAILED_PROBES) <= process_info._FAILED_PROBE_LIMIT


def test_rejected_prefix_form_still_uses_full_listing(probe):
    binary, outcomes, calls = probe
    outcomes.extend(["error", _LISTING])
    assert process_info.frame_fields(binary) == frozenset({process_info.NATIVE, process_info.ENCAP})
    assert [query for query, _ in calls] == ["fields,frame.", "fields"]


def test_both_queries_rejected_returns_empty_without_raising(probe):
    binary, outcomes, calls = probe
    outcomes.extend(["error", "error"])
    assert process_info.frame_fields(binary) == frozenset()
    assert len(calls) == 2
