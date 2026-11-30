"""Per-run detection profiles preserve default decisions and reject bad tuning."""

from __future__ import annotations

import pytest


def test_default_profile_is_stable_and_custom_threshold_changes_flow_gate(tmp_path):
    from app.analysis.flow_analysis import detect_flow_asymmetry
    from app.detectors.profiles import load_detection_profile

    default = load_detection_profile()
    assert len(default.sha256) == 64
    assert default.thresholds["flow_asymmetry_min_bytes"] == 1_000_000
    flow = {"src": "10.0.0.2", "dst": "8.8.8.8", "bytes": 900_000, "count": 10}
    assert detect_flow_asymmetry([flow], profile=default) == []
    path = tmp_path / "custom.yaml"
    path.write_text(
        (default.path.read_text()).replace("flow_asymmetry_min_bytes: 1000000", "flow_asymmetry_min_bytes: 800000")
    )
    custom = load_detection_profile(path=path)
    assert custom.sha256 != default.sha256
    assert detect_flow_asymmetry([flow], profile=custom)


def test_invalid_profile_reports_exact_field(tmp_path):
    from app.detectors.profiles import load_detection_profile

    path = tmp_path / "bad.yaml"
    path.write_text("schema_version: 1\nname: bad\nthresholds:\n  flow_asymmetry_min_bytes: -1\n")
    with pytest.raises(ValueError, match="flow_asymmetry_min_bytes"):
        load_detection_profile(path=path)
