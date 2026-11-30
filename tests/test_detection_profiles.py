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


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("  beacon_min_samples: 4\n", "", "Missing detection threshold: beacon_min_samples"),
        ("flow_asymmetry_ratio: 10.0", "flow_asymmetry_ratio: .inf", "flow_asymmetry_ratio must be finite"),
    ],
)
def test_invalid_profile_names_the_missing_or_nonfinite_threshold(tmp_path, old, new, message):
    from app.detectors.profiles import load_detection_profile

    path = tmp_path / "invalid.yaml"
    path.write_text(load_detection_profile().path.read_text().replace(old, new))
    with pytest.raises(ValueError, match=message):
        load_detection_profile(path=path)


def test_named_profile_cannot_resolve_as_a_different_worker_profile(tmp_path, monkeypatch):
    from app.detectors import profiles
    from app.services.settings import RunSettings, effective_option_snapshot, run_profile

    default = profiles.load_detection_profile()
    monkeypatch.setattr(profiles, "_ROOT", tmp_path)
    path = tmp_path / "triage.yaml"
    path.write_text(default.path.read_text())
    with pytest.raises(ValueError, match="Detection profile name must match triage"):
        RunSettings.resolve(explicit={"detection_profile": "triage"}, saved={}, environ={})

    path.write_text(default.path.read_text().replace("name: default", "name: triage"))
    settings = RunSettings.resolve(explicit={"detection_profile": "triage"}, saved={}, environ={})
    assert effective_option_snapshot(settings)["detection_profile"] == "triage"
    receipt = run_profile(settings, tool_versions={}, rules_sha256=None)
    assert receipt["detection_profile_hash"] == profiles.load_detection_profile("triage").sha256


@pytest.mark.parametrize(
    "entries",
    [
        "  '*.service.test': [192.0.2.1]\n",
        "  backup.service.test: []\n",
        "  backup.service.test: [bad-address]\n",
    ],
)
def test_approved_upload_inventory_rejects_wildcards_and_invalid_addresses(tmp_path, entries):
    from app.detectors.profiles import load_detection_profile

    path = tmp_path / "invalid.yaml"
    path.write_text(load_detection_profile().path.read_text() + "approved_uploads:\n" + entries)
    with pytest.raises(ValueError):
        load_detection_profile(path=path)


@pytest.mark.parametrize("reload", [False, True], ids=["startup", "reload"])
def test_legacy_config_loads_saved_detection_profile_for_foreground_run(tmp_path, monkeypatch, reload):
    import streamlit as st

    from app.analysis.flow_analysis import detect_flow_asymmetry, detect_port_anomalies
    from app.detectors import profiles
    from app.ui.config_ui import init_config_defaults, load_config, save_config
    from app.utils.config_manager import ConfigManager

    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_DETECTION_PROFILE", raising=False)
    manager = ConfigManager(tmp_path / "settings.json")
    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    default = profiles.load_detection_profile()
    (tmp_path / "default.yaml").write_text(default.path.read_text())
    (tmp_path / "triage.yaml").write_text(
        default.path.read_text()
        .replace("name: default", "name: triage")
        .replace("flow_asymmetry_ratio: 10.0", "flow_asymmetry_ratio: 50.0")
        .replace("c2_ports: [4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337]", "c2_ports: [9443]")
    )
    monkeypatch.setattr(profiles, "_ROOT", tmp_path)

    st.session_state.clear()
    try:
        if reload:
            init_config_defaults()
        manager.set("cfg_detection_profile", "triage")
        if reload:
            assert load_config()
        else:
            init_config_defaults()

        profile = profiles.load_detection_profile(st.session_state.get("cfg_detection_profile") or "default")
        flows = [
            {
                "src": "10.0.0.2",
                "dst": "8.8.8.8",
                "sport": "12000",
                "dport": "4444",
                "proto": "tcp",
                "count": 8_000,
                "bytes": 12_000_000,
            },
            {
                "src": "8.8.8.8",
                "dst": "10.0.0.2",
                "sport": "4444",
                "dport": "12000",
                "proto": "tcp",
                "count": 400,
                "bytes": 600_000,
            },
        ]
        assert detect_flow_asymmetry(flows, profile=default)[0].is_suspicious
        assert detect_port_anomalies(flows, profile=default)[0].port == 4444
        assert profile.name == "triage"
        assert not detect_flow_asymmetry(flows, profile=profile)[0].is_suspicious
        assert detect_port_anomalies(flows, profile=profile) == []
        assert save_config()
        assert manager.load_saved_value("cfg_detection_profile") == "triage"

        # This settings form has no profile control and must preserve a newer saved choice.
        manager.set("cfg_detection_profile", "default")
        assert save_config()
        assert manager.load_saved_value("cfg_detection_profile") == "default"
        assert load_config()
        assert st.session_state["cfg_detection_profile"] == "default"

        # Removing the explicit setting lets the foreground selector use its environment fallback.
        manager.clear()
        assert load_config()
        assert st.session_state.get("cfg_detection_profile") is None
    finally:
        st.session_state.clear()
