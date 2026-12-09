"""Finding links must be reproducible from the saved, original packet evidence."""

from dataclasses import replace

import pytest

from app.analysis.process_correlation import correlate_finding_processes
from app.contracts.findings import EvidenceRef, Finding


def _finding(detector, frames, uid=None):
    return Finding.create(
        detector=detector,
        detector_version="1",
        key={"fixture": detector},
        category=detector,
        severity="high",
        confidence=0.8,
        title=detector,
        summary="Test finding",
        entities={},
        evidence_refs=[EvidenceRef(source="tshark.flow", frames=frames, uid=uid)],
    )


def _process(frames, **changes):
    return (
        dict(
            role="native",
            section=1,
            interface=0,
            pid=42,
            start_time="2026-01-01T00:00:00Z",
            name="test-worker",
            count=len(frames),
            frames=frames,
            single_frames=frames,
        )
        | changes
    )


def _features(*flow_rows, partial=False):
    return {
        "parse_stats": {"process_info": {"reader": "available", "partial": partial}},
        "flows": [{"processes": rows} for rows in flow_rows],
    }


def test_distinct_findings_share_an_instance_and_only_their_own_support():
    one = _finding("beacon", [1, 2, 3, 4, 5], "C1")
    two = _finding("flow", [8, 10], "C2")
    rows = _features(
        [_process([1, 2, 3, 4], single_frames=[1, 2]), _process([3], pid=9, single_frames=[])],
        [_process([8, 10])],
        partial=True,
    )
    result = correlate_finding_processes(rows, [one, two])
    (link,) = result["links"]
    ends = {s["finding_id"]: s for s in [link["left"], link["right"]]}
    assert (link["name"], link["pid"], link["section"], link["interface"]) == ("test-worker", 42, 1, 0)
    assert ends[one.id]["frames"] == [1, 2] and ends[one.id]["shared_frames"] == [3, 4]
    assert ends[two.id]["frames"] == [8, 10] and ends[two.id]["shared_frames"] == []
    assert not result["limited"]
    assert result == correlate_finding_processes(rows, [two, one])


@pytest.mark.parametrize(
    "patch",
    [
        {"start_time": None},
        {"start_time": "later"},
        {"section": 2},
        {"interface": 1},
        {"interface": None},
        {"pid": 9},
        {"name": "different"},
        {"single_frames": []},
        {"role": "darwin_effective"},
    ],
)
def test_identity_scope_and_incomplete_or_shared_evidence(patch):
    rows = _features([_process([1])], [_process([2], **patch)])
    assert not correlate_finding_processes(rows, [_finding("beacon", [1]), _finding("flow", [2])])["links"]


def test_connection_only_overlapping_sources_and_derivatives_are_not_independent():
    rows = _features([_process([1, 2])])
    first = _finding("beacon", [1], "C1")
    for second in (
        _finding("flow", [], "C2"),
        _finding("flow", [2], "C1"),
        _finding("flow", [1, 2]),
        _finding("correlation", [2]),
        replace(_finding("other", [2]), category="beacon"),
    ):
        assert not correlate_finding_processes(rows, [first, second])["links"]


def test_missing_name_uses_recorded_lifetime_and_preserves_nanosecond_pid_reuse():
    key = "2026-01-01T00:00:00.000000001+0000"
    named = _process([1], start_time=key)
    unnamed = _process([2], start_time=key, name=None)
    findings = [_finding("beacon", [1]), _finding("flow", [2])]
    rows = _features([named], [unnamed])
    assert correlate_finding_processes(rows, findings)["links"][0]["name"] == "test-worker"
    unnamed["start_time"] = "2026-01-01T00:00:00.000000002+0000"
    assert not correlate_finding_processes(rows, findings)["links"]
    for unusable in ["unknown", "1970-01-01T00:00:00Z", "2026-01-01"]:
        named["start_time"] = unnamed["start_time"] = unusable
        assert not correlate_finding_processes(rows, findings)["links"]


def test_legacy_rows_cannot_certify_exclusive_frames():
    row = _process([1, 2])
    del row["single_frames"]
    findings = [_finding("flow", [1]), _finding("beacon", [2])]
    for partial in (True, False):
        result = correlate_finding_processes(_features([row], partial=partial), findings)
        assert not result["links"]
        assert result["legacy_observations"]
    current = correlate_finding_processes(_features([_process([1, 2])]), findings)
    assert current["links"] and not current["legacy_observations"]


def test_limits_preserve_the_original_frame_comparison_and_disclose_omissions(monkeypatch):
    import app.analysis.process_correlation as correlation

    monkeypatch.setattr(correlation, "MAX_DISPLAY_FRAMES", 1)
    rows = _features([_process([1, 2, 3, 4, 5])])
    a, b, c = _finding("a", [1, 5]), _finding("b", [2, 5]), _finding("c", [3, 4])
    result = correlate_finding_processes(rows, [a, b, c])
    assert len(result["links"]) == 2
    assert all(c.id in (link["left"]["finding_id"], link["right"]["finding_id"]) for link in result["links"])
    assert all(link["left"]["sampled"] and link["right"]["sampled"] for link in result["links"])
    monkeypatch.setattr(correlation, "MAX_LINKS", 1)
    assert correlate_finding_processes(rows, [a, b, c])["limited"]


def test_instance_breakdown_preserves_lifetimes_and_shared_only_evidence_for_one_finding():
    original = "2026-01-01T00:00:00.000000001Z"
    reused = "2026-01-01T00:00:00.000000002Z"
    finding = _finding("beacon", [4, 2, 3, 2])
    features = _features(
        [_process([2, 3], single_frames=[2], start_time=original)],
        [_process([3], single_frames=[], start_time=reused), _process([4], start_time=None)],
    )
    result = correlate_finding_processes(features, [finding], include_instances=True)
    assert result["links"] == []
    assert not result["instances_limited"]
    first, second = result["instances"]
    assert first["pid"] == second["pid"] == 42 and first["name"] == second["name"] == "test-worker"
    assert first["start_time"] == original and second["start_time"] == reused
    assert first["findings"] == [{"finding_id": finding.id, "frames": [2], "shared_frames": [3], "sampled": False}]
    assert second["findings"] == [{"finding_id": finding.id, "frames": [], "shared_frames": [3], "sampled": False}]


def test_breakdown_limits_are_independent_of_pair_search(monkeypatch):
    import app.analysis.process_correlation as correlation

    features = _features([_process([1, 2, 3])])
    findings = [_finding("beacon", [1]), _finding("flow", [2]), _finding("dns", [3])]
    monkeypatch.setattr(correlation, "MAX_LINKS", 0)
    result = correlate_finding_processes(features, findings, include_instances=True)
    assert result["limited"] and not result["instances_limited"]
    assert len(result["instances"][0]["findings"]) == 3
    monkeypatch.setattr(correlation, "MAX_INSTANCE_SUPPORTS", 1)
    monkeypatch.setattr(correlation, "MAX_LINKS", 3)
    result = correlate_finding_processes(features, findings, include_instances=True)
    assert not result["limited"] and result["instances_limited"]
    assert len(result["instances"][0]["findings"]) == 1 and len(result["links"]) == 3
