"""Effective analysis settings must preserve explicit values and policy ceilings."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.services.settings import RunSettings, effective_option_snapshot, run_profile


def test_explicit_zero_and_false_win_over_saved_and_environment():
    settings = RunSettings.resolve(
        explicit={"pyshark_packet_limit": 0, "osint_enabled": False, "do_zeek": False, "osint_top_n": 0},
        saved={"cfg_pyshark_limit": 300, "cfg_osint_top_ips": 30, "cfg_do_zeek": True},
        environ={"PCAP_HUNTER_PYSHARK_LIMIT": "500", "PCAP_HUNTER_OSINT_TOP_IPS": "70"},
    )
    assert settings.options.pyshark_packet_limit == 0
    assert settings.options.osint_top_n == 0
    assert settings.options.do_zeek is False
    assert settings.options.osint_enabled is False


@pytest.mark.parametrize(
    ("explicit", "policy", "expected_policy", "expected_osint"),
    [
        ({"egress_policy": "full", "osint_enabled": True}, "offline", "offline", False),
        ({"egress_policy": "full", "osint_enabled": True}, "intel-only", "intel-only", True),
        ({"egress_policy": "offline", "osint_enabled": True}, None, "offline", False),
        ({"osint_enabled": True}, None, "intel-only", True),
    ],
)
def test_case_policy_is_a_hard_ceiling(explicit, policy, expected_policy, expected_osint):
    settings = RunSettings.resolve(explicit=explicit, saved={}, environ={}, policy=policy)
    assert settings.egress_policy == expected_policy
    assert settings.options.osint_enabled is expected_osint


def test_agent_offline_run_does_not_depend_on_unrelated_llm_configuration():
    settings = RunSettings.resolve(
        explicit={"osint_enabled": False, "llm_enabled": False, "pyshark_packet_limit": 200000},
        saved={"cfg_llm_provider": "invalid-old-value", "cfg_openai_base_url": "bad-url"},
        environ={"OPENAI_API_KEY": "cloud-secret"},
        policy="offline",
    )
    assert settings.egress_policy == "offline"
    assert settings.options.osint_enabled is False
    assert settings.options.llm_enabled is False
    assert settings.llm.api_key is None


@pytest.mark.parametrize(("packet_limit", "expected_limit"), [(None, 200000), (-1, 0)])
def test_api_ingress_keeps_llm_opt_in_even_when_full_egress_is_selected(
    tmp_path, monkeypatch, packet_limit, expected_limit
):
    # Run from an empty cwd so a developer checkout's real ./data is never treated as the legacy data root.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("app.services.paths._PROJECT_DATA", tmp_path / "no-legacy-data")
    from app.api.app import create_app
    from app.api.deps import get_key_repo, get_queue, get_repo, get_settings
    from app.api.routers import pcaps

    fixture = Path(__file__).parent / "fixtures" / "tiny.pcap"
    submissions = []

    class Queue:
        def enqueue(self, submission):
            submissions.append(submission)
            return "j_api"

    monkeypatch.setattr(pcaps, "get_queue", lambda: Queue())
    monkeypatch.setattr(
        pcaps,
        "get_config_manager",
        lambda: SimpleNamespace(load_saved=lambda: {"cfg_llm_enabled": True, "cfg_llm_provider": "bad-old-value"}),
    )
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "cases.db"))
    data_root = tmp_path / "custom-data"
    working_dir = tmp_path / "operator"
    working_dir.mkdir()
    monkeypatch.chdir(working_dir)
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(data_root))
    monkeypatch.delenv("PCAP_HUNTER_API_UPLOADS_DIR", raising=False)
    get_settings.cache_clear()
    get_repo.cache_clear()
    get_key_repo.cache_clear()
    get_queue.cache_clear()
    try:
        client = TestClient(create_app())
        with fixture.open("rb") as capture:
            response = client.post(
                "/api/v1/pcaps",
                headers={"Authorization": "Bearer MAIN"},
                files={"pcap": ("tiny.pcap", capture, "application/vnd.tcpdump.pcap")},
                data={
                    "name": "example",
                    "egress_policy": "full",
                    **({"pyshark_packet_limit": str(packet_limit)} if packet_limit is not None else {}),
                },
            )
        assert response.status_code == 202, response.text
    finally:
        get_settings.cache_clear()
        get_repo.cache_clear()
        get_key_repo.cache_clear()
        get_queue.cache_clear()
    assert len(submissions) == 1
    assert submissions[0].options["llm_enabled"] is False
    assert submissions[0].options["pyshark_packet_limit"] == expected_limit
    assert Path(submissions[0].pcap_path).parent == (data_root / "api_uploads").resolve()
    assert Path(submissions[0].pcap_path).exists()


def test_environment_key_is_withheld_for_changed_origin():
    settings = RunSettings.resolve(
        explicit={"llm_enabled": True},
        saved={"cfg_llm_provider": "openai", "cfg_openai_base_url": "https://proxy.example/v1"},
        environ={"OPENAI_API_KEY": "environment-secret", "OPENAI_BASE_URL": "https://api.openai.com/v1"},
    )
    assert settings.llm.api_key is None
    assert "llm_env_key_withheld_base_url_changed" in settings.warnings


def test_stored_key_can_bind_to_its_saved_destination():
    settings = RunSettings.resolve(
        explicit={},
        saved={
            "cfg_llm_provider": "openai",
            "cfg_openai_base_url": "https://proxy.example/v1",
            "cfg_openai_cloud_key": "stored-secret",
        },
        environ={"OPENAI_API_KEY": "environment-secret"},
    )
    assert settings.llm.api_key == "stored-secret"


def test_osint_key_shape_and_short_saved_key_fallback_match_worker():
    settings = RunSettings.resolve(
        explicit={"egress_policy": "intel-only"},
        saved={"cfg_vt_key": "short", "cfg_otx_key": "saved-otx-key"},
        environ={"VT_KEY": "environment-vt-key"},
    )
    assert settings.osint_keys == {"VT_KEY": "environment-vt-key", "OTX_KEY": "saved-otx-key"}


def test_run_profile_is_stable_and_never_serializes_keys():
    settings = RunSettings.resolve(
        explicit={"pyshark_packet_limit": 0, "egress_policy": "full"},
        saved={"cfg_llm_provider": "openai", "cfg_openai_cloud_key": "stored-secret", "cfg_vt_key": "vt-secret-key"},
        environ={},
    )
    first = run_profile(settings, tool_versions={"zeek": "9.0.1", "tshark": "4.6.9"}, rules_sha256="abc")
    second = run_profile(settings, tool_versions={"tshark": "4.6.9", "zeek": "9.0.1"}, rules_sha256="abc")
    assert first == second
    assert first["profile_sha256"] and len(first["profile_sha256"]) == 64
    serialized = json.dumps(first)
    assert "stored-secret" not in serialized
    assert "vt-secret-key" not in serialized
    assert first["pyshark_packet_limit"] == 0
    snapshot = json.dumps(effective_option_snapshot(settings))
    assert "stored-secret" not in snapshot
    assert "vt-secret-key" not in snapshot


def test_effective_snapshot_and_profile_distinguish_endpoint_paths_without_exposing_them():
    def settings_for(path):
        return RunSettings.resolve(
            explicit={
                "llm_enabled": True,
                "llm_provider": "openai",
                "llm_endpoint": f"https://proxy.example/v1/{path}",
                "llm_language": "Traditional Chinese",
                "llm_context_window": 64000,
                "llm_unlimited_context": True,
            },
            saved={},
            environ={},
        )

    tenant_a = settings_for("tenant-a-secret")
    tenant_b = settings_for("tenant-b-secret")
    first = effective_option_snapshot(tenant_a)
    second = effective_option_snapshot(tenant_b)
    assert first["_llm_language"] == "Traditional Chinese"
    assert first["_llm_context_window"] == 64000
    assert first["_llm_unlimited_context"] is True
    assert first["_llm_endpoint_identity"] != second["_llm_endpoint_identity"]
    assert (
        run_profile(tenant_a, tool_versions={}, rules_sha256=None)["profile_sha256"]
        != run_profile(tenant_b, tool_versions={}, rules_sha256=None)["profile_sha256"]
    )
    assert "tenant-a-secret" not in json.dumps(first)
    assert "tenant-a-secret" not in json.dumps(run_profile(tenant_a, tool_versions={}, rules_sha256=None))


def test_blank_saved_openai_url_uses_effective_environment_destination_in_identity():
    saved = {"cfg_llm_provider": "openai", "cfg_openai_base_url": ""}
    first = RunSettings.resolve(
        explicit={}, saved=saved, environ={"OPENAI_BASE_URL": "https://proxy.example/v1/tenant-a"}
    )
    second = RunSettings.resolve(
        explicit={}, saved=saved, environ={"OPENAI_BASE_URL": "https://proxy.example/v1/tenant-b"}
    )

    assert first.llm.endpoint == "https://proxy.example/v1/tenant-a"
    assert second.llm.endpoint == "https://proxy.example/v1/tenant-b"
    assert (
        effective_option_snapshot(first)["_llm_endpoint_identity"]
        != effective_option_snapshot(second)["_llm_endpoint_identity"]
    )
    assert (
        run_profile(first, tool_versions={}, rules_sha256=None)["profile_sha256"]
        != run_profile(second, tool_versions={}, rules_sha256=None)["profile_sha256"]
    )
    assert "tenant-a" not in json.dumps(effective_option_snapshot(first))


def test_blank_saved_lmstudio_url_uses_effective_environment_destination_in_identity():
    saved = {"cfg_llm_provider": "lmstudio", "cfg_llm_endpoint": ""}
    first = RunSettings.resolve(explicit={}, saved=saved, environ={"LMSTUDIO_BASE_URL": "http://localhost:1234/v1/a"})
    second = RunSettings.resolve(explicit={}, saved=saved, environ={"LMSTUDIO_BASE_URL": "http://localhost:1234/v1/b"})

    assert first.llm.endpoint == "http://localhost:1234/v1/a"
    assert (
        effective_option_snapshot(first)["_llm_endpoint_identity"]
        != effective_option_snapshot(second)["_llm_endpoint_identity"]
    )
    assert (
        run_profile(first, tool_versions={}, rules_sha256=None)["profile_sha256"]
        != run_profile(second, tool_versions={}, rules_sha256=None)["profile_sha256"]
    )


def test_anthropic_sdk_environment_destination_is_in_identity():
    saved = {"cfg_llm_provider": "anthropic"}
    first = RunSettings.resolve(
        explicit={},
        saved=saved,
        environ={"ANTHROPIC_API_KEY": "example-secret", "ANTHROPIC_BASE_URL": "https://anthropic.example/tenant-a"},
    )
    second = RunSettings.resolve(
        explicit={},
        saved=saved,
        environ={"ANTHROPIC_API_KEY": "example-secret", "ANTHROPIC_BASE_URL": "https://anthropic.example/tenant-b"},
    )

    assert first.llm.endpoint == "https://anthropic.example/tenant-a"
    assert (
        effective_option_snapshot(first)["_llm_endpoint_identity"]
        != effective_option_snapshot(second)["_llm_endpoint_identity"]
    )
    assert (
        run_profile(first, tool_versions={}, rules_sha256=None)["profile_sha256"]
        != run_profile(second, tool_versions={}, rules_sha256=None)["profile_sha256"]
    )
    assert "example-secret" not in json.dumps(effective_option_snapshot(first))


@pytest.mark.parametrize(
    ("provider", "saved_url", "expected"),
    [
        ("openai", {"cfg_openai_base_url": ""}, "https://api.openai.com/v1"),
        ("anthropic", {}, "https://api.anthropic.com"),
    ],
)
def test_cloud_provider_default_destination_has_an_identity(provider, saved_url, expected):
    settings = RunSettings.resolve(explicit={}, saved={"cfg_llm_provider": provider, **saved_url}, environ={})
    assert settings.llm.endpoint == expected
    assert effective_option_snapshot(settings)["_llm_endpoint_identity"] is not None


@pytest.mark.parametrize(
    ("provider", "saved_url", "env_name"),
    [
        ("openai", "cfg_openai_base_url", "OPENAI_BASE_URL"),
        ("lmstudio", "cfg_llm_endpoint", "LMSTUDIO_BASE_URL"),
    ],
)
def test_saved_endpoint_ignores_invalid_lower_priority_environment_url(provider, saved_url, env_name):
    settings = RunSettings.resolve(
        explicit={},
        saved={"cfg_llm_provider": provider, saved_url: "https://saved.example/v1"},
        environ={env_name: "not-a-url"},
    )
    assert settings.llm.endpoint == "https://saved.example/v1"


@pytest.mark.parametrize(
    "saved",
    [
        {"cfg_llm_provider": "bad-provider"},
        {"cfg_llm_provider": "lmstudio", "cfg_openai_auth_mode": "subscription", "cfg_llm_endpoint": "bad-url"},
        {"cfg_llm_provider": "openai", "cfg_openai_base_url": "https://key:secret@example.com/v1"},
    ],
)
def test_invalid_provider_or_active_endpoint_fails_closed(saved):
    with pytest.raises(ValueError):
        RunSettings.resolve(explicit={}, saved=saved, environ={})


def test_invalid_subscription_model_is_a_settings_validation_error():
    with pytest.raises(ValueError, match="model"):
        RunSettings.resolve(
            explicit={},
            saved={
                "cfg_llm_provider": "openai",
                "cfg_openai_auth_mode": "subscription",
                "cfg_openai_subscription_model": "--unsafe-flag",
            },
            environ={},
        )


def test_legacy_session_keeps_explicit_zero_limits(tmp_path, monkeypatch):
    import streamlit as st

    from app.ui.config_ui import init_config_defaults
    from app.utils.config_manager import ConfigManager

    manager = ConfigManager(config_path=tmp_path / "settings.json")
    manager.set("cfg_pyshark_limit", 0)
    manager.set("cfg_osint_top_ips", 0)
    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    st.session_state.clear()
    try:
        init_config_defaults()
        assert st.session_state["cfg_limit_packets"] == 0
        assert st.session_state["cfg_osint_top_ips"] == 0
    finally:
        st.session_state.clear()
