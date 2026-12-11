"""Saved LLM settings beat environment variables, which beat built-in defaults.

Regression: ConfigManager.load() merges DEFAULT_CONFIG, so a truthy default such
as cfg_llm_provider="lmstudio" used to hide LLM_PROVIDER and the other LLM env
vars. Precedence is explicit file key, then env, then the built-in default.

A later regression: set(), the workbench settings save, and legacy key migration
write that merged dict back to disk. Explicitness has to survive those writes.
Only keys the user set are explicit, including a choice equal to the default.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.api.queue import _load_llm_settings
from app.database.repository import CaseRepository
from app.utils.config_manager import DEFAULT_CONFIG, ConfigManager
from app.web import app as web_app

LLM_ENV = (
    "LLM_PROVIDER",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_MODEL",
    "LMSTUDIO_API_KEY",
    "LMSTUDIO_BASE_URL",
    "LMSTUDIO_MODEL",
    "LMSTUDIO_LANGUAGE",
    "LLM_CONTEXT_WINDOW",
    "LLM_UNLIMITED_CONTEXT",
    "PCAP_HUNTER_CONFIG_KEY",
    "PCAP_HUNTER_CONFIG_KEY_FILE",
)


@pytest.fixture
def manager(tmp_path, monkeypatch):
    for name in LLM_ENV:
        monkeypatch.delenv(name, raising=False)
    config = ConfigManager(tmp_path / "settings.json")
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: config)
    return config


def test_load_merges_defaults_but_explicit_keys_stay_empty(manager):
    """The bug hid behind stubs that returned load() without DEFAULT_CONFIG."""
    assert manager.load()["cfg_llm_provider"] == DEFAULT_CONFIG["cfg_llm_provider"] == "lmstudio"
    assert manager.load()["cfg_llm_model"] == DEFAULT_CONFIG["cfg_llm_model"]
    assert manager.explicit_keys() == set()
    assert "cfg_llm_provider" not in manager.load_saved()


def test_unsaved_llm_settings_follow_the_environment(manager, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_MODEL", "gpt-env")
    monkeypatch.setenv("LMSTUDIO_LANGUAGE", "Deutsch")
    monkeypatch.setenv("LLM_CONTEXT_WINDOW", "64000")
    monkeypatch.setenv("LLM_UNLIMITED_CONTEXT", "true")

    provider, _base, _key, model, language, context, unlimited, auth_mode = _load_llm_settings()

    assert provider == "openai"
    assert model == "gpt-env"
    assert language == "Deutsch"
    assert context == 64000
    assert unlimited is True
    assert auth_mode == "api_key"


def test_unsaved_lmstudio_model_follows_the_environment(manager, monkeypatch):
    monkeypatch.setenv("LMSTUDIO_MODEL", "env-local-model")

    _provider, _base, _key, model, language, context, unlimited, _auth = _load_llm_settings()

    assert model == "env-local-model"
    assert language == DEFAULT_CONFIG["cfg_llm_language"]
    assert context == DEFAULT_CONFIG["cfg_llm_context_window"]
    assert unlimited is False


def test_explicit_value_wins_even_when_it_equals_the_default(manager, monkeypatch):
    """Do not detect 'saved' by comparing with the default: lmstudio is both."""
    manager.save({"cfg_llm_provider": "lmstudio", "cfg_llm_unlimited_context": False})
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_UNLIMITED_CONTEXT", "true")
    monkeypatch.setenv("LMSTUDIO_MODEL", "env-local-model")

    provider, _base, _key, model, _language, _context, unlimited, _auth = _load_llm_settings()

    assert provider == "lmstudio"
    assert unlimited is False
    # Model was not saved, so the environment still applies.
    assert model == "env-local-model"
    assert manager.explicit_keys() == {"cfg_llm_provider", "cfg_llm_unlimited_context"}


def test_set_of_an_unrelated_key_does_not_pin_the_default_provider(manager, monkeypatch):
    """set() persists merged defaults; that must not count as choosing LM Studio."""
    monkeypatch.setenv("LLM_PROVIDER", "openai")

    manager.set("cfg_osint_top_ips", 10)

    assert manager.load()["cfg_osint_top_ips"] == 10
    assert "cfg_llm_provider" not in manager.explicit_keys()
    assert _load_llm_settings()[0] == "openai"


def test_unrelated_workbench_save_keeps_the_environment_provider(manager, monkeypatch, tmp_path):
    """The settings form re-sends every displayed default. Only the edit is explicit."""
    monkeypatch.setattr(web_app, "get_config_manager", lambda: manager)
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)
    monkeypatch.setattr(web_app, "get_repo", lambda: CaseRepository(db_path=str(tmp_path / "cases.db")))
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    current = manager.load()
    draft = {key: current[key] for key in web_app.CONFIG_KEYS if key in current}
    draft["cfg_osint_top_ips"] = 10

    with TestClient(web_app.create_app(), base_url="http://localhost") as client:
        response = client.put("/api/ui/settings", json=draft)

    assert response.status_code == 200, response.text
    assert manager.load()["cfg_osint_top_ips"] == 10
    assert "cfg_llm_provider" not in manager.explicit_keys()
    assert _load_llm_settings()[0] == "openai"


def test_legacy_plaintext_key_migration_keeps_the_environment_provider(manager, monkeypatch):
    """Rewriting a pre-record file must not promote every merged default to explicit."""
    manager.config_path.write_text(json.dumps({"cfg_vt_key": "legacy-dummy"}))
    monkeypatch.setenv("LLM_PROVIDER", "openai")

    assert manager.load()["cfg_vt_key"] == "legacy-dummy"
    assert "ENC2[" in manager.config_path.read_text()
    assert "legacy-dummy" not in manager.config_path.read_text()
    assert manager.explicit_keys() == {"cfg_vt_key"}
    assert _load_llm_settings()[0] == "openai"


def test_sparse_legacy_file_keeps_an_explicit_default_provider(manager, monkeypatch):
    """A pre-record save of only the default provider is still a user choice.

    The value-equals-default rule applies to files that materialized most of
    DEFAULT_CONFIG. A sparse file has no such fillers, so every key in it is
    explicit — including lmstudio, which is also the built-in default.
    """
    manager.config_path.write_text(json.dumps({"cfg_llm_provider": "lmstudio"}))
    monkeypatch.setenv("LLM_PROVIDER", "openai")

    assert manager.explicit_keys() == {"cfg_llm_provider"}
    assert _load_llm_settings()[0] == "lmstudio"


def test_full_legacy_file_does_not_treat_materialized_defaults_as_explicit(manager, monkeypatch):
    """A save-all file with no record still uses the equal-to-default rule."""
    raw = dict(DEFAULT_CONFIG)
    raw["cfg_osint_top_ips"] = 10
    manager.config_path.write_text(json.dumps(raw))
    monkeypatch.setenv("LLM_PROVIDER", "openai")

    assert "cfg_llm_provider" not in manager.explicit_keys()
    assert "cfg_osint_top_ips" in manager.explicit_keys()
    assert _load_llm_settings()[0] == "openai"


def test_legacy_streamlit_save_of_unchanged_defaults_keeps_the_environment_provider(manager, monkeypatch):
    """The legacy settings form saves its initialized session. Untouched defaults stay overridable."""
    import streamlit as st

    from app.ui.config_ui import init_config_defaults, save_config

    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    st.session_state.clear()
    try:
        init_config_defaults()
        assert st.session_state["cfg_llm_provider"] == "lmstudio"
        st.session_state["cfg_osint_top_ips"] = 10

        assert save_config() is True
        assert manager.load()["cfg_osint_top_ips"] == 10
        assert "cfg_llm_provider" not in manager.explicit_keys()
        assert "cfg_osint_top_ips" in manager.explicit_keys()
        assert _load_llm_settings()[0] == "openai"
    finally:
        st.session_state.clear()


def test_legacy_streamlit_save_keeps_a_provider_the_user_already_set(manager, monkeypatch):
    """An unrelated legacy save must not drop an explicit choice equal to the default."""
    import streamlit as st

    from app.ui.config_ui import init_config_defaults, save_config

    manager.set("cfg_llm_provider", "lmstudio")
    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    st.session_state.clear()
    try:
        init_config_defaults()
        st.session_state["cfg_osint_top_ips"] = 10

        assert save_config() is True
        assert "cfg_llm_provider" in manager.explicit_keys()
        assert _load_llm_settings()[0] == "lmstudio"
    finally:
        st.session_state.clear()


def test_legacy_save_preserves_explicit_offline_under_full_environment_fallback(manager, monkeypatch):
    import streamlit as st

    from app.security.egress import EgressPolicy
    from app.services.settings import read_trusted_egress_policy
    from app.ui.config_ui import save_config

    manager.set("cfg_egress_policy", "offline")
    manager.set("cfg_openai_auth_mode", "subscription")
    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    monkeypatch.setenv("PCAP_HUNTER_EGRESS_POLICY", "full")
    st.session_state.clear()
    try:
        st.session_state["cfg_osint_top_ips"] = 10

        assert save_config()
        assert manager.load_saved_value("cfg_osint_top_ips") == 10
        assert manager.load_saved_value("cfg_openai_auth_mode") == "subscription"
        assert manager.load_saved_value("cfg_egress_policy") == "offline"
        assert read_trusted_egress_policy(lambda: manager) is EgressPolicy.OFFLINE
    finally:
        st.session_state.clear()


def test_legacy_save_keeps_unreadable_policy_fail_closed(manager, monkeypatch):
    import streamlit as st

    from app.security.egress import EgressPolicy
    from app.services.settings import read_trusted_egress_policy
    from app.ui.config_ui import save_config

    malformed = '{"schema_version": 1, "_explicit_keys": "cfg_egress_policy"}'
    manager.config_path.write_text(malformed)
    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    monkeypatch.setenv("PCAP_HUNTER_EGRESS_POLICY", "full")
    st.session_state.clear()
    try:
        st.session_state["cfg_osint_top_ips"] = 10
        assert not save_config()
        assert manager.config_path.read_text() == malformed
        assert read_trusted_egress_policy(lambda: manager) is EgressPolicy.OFFLINE
    finally:
        st.session_state.clear()


def test_legacy_save_does_not_pin_environment_seeded_credentials(manager, monkeypatch):
    """An unrelated legacy save must not freeze keys that init copied from the environment.

    Reviewer probe: empty config, LLM_PROVIDER and OPENAI_API_KEY set, plus VT_KEY.
    After init and a save that only changes the OSINT limit, rotating those env
    vars still wins.
    """
    import streamlit as st

    from app.api.queue import _load_osint_keys
    from app.ui.config_ui import init_config_defaults, save_config

    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "env-openai-key-1")
    monkeypatch.setenv("VT_KEY", "vt-env-key-1")
    st.session_state.clear()
    try:
        init_config_defaults()
        seeded = st.session_state.get("_env_seeded_keys")
        assert isinstance(seeded, dict)
        assert "cfg_openai_api_key" in seeded
        assert "cfg_vt" in seeded
        st.session_state["cfg_osint_top_ips"] = 10

        assert save_config() is True
        assert manager.load()["cfg_osint_top_ips"] == 10
        assert "cfg_openai_cloud_key" not in manager.explicit_keys()
        assert "cfg_vt_key" not in manager.explicit_keys()
        assert "cfg_llm_provider" not in manager.explicit_keys()

        monkeypatch.setenv("OPENAI_API_KEY", "rotated-openai-key-2")
        monkeypatch.setenv("VT_KEY", "vt-env-key-2")
        provider, _base, api_key = _load_llm_settings()[:3]
        assert provider == "openai"
        assert api_key == "rotated-openai-key-2"
        assert _load_osint_keys()["VT_KEY"] == "vt-env-key-2"
        stored = manager.config_path.read_text()
        assert "env-openai-key-1" not in stored
        assert "vt-env-key-1" not in stored
    finally:
        st.session_state.clear()


def test_legacy_save_keeps_a_key_the_user_changed_away_from_the_env_seed(manager, monkeypatch):
    import streamlit as st

    from app.ui.config_ui import init_config_defaults, save_config

    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "env-openai-key-1")
    st.session_state.clear()
    try:
        init_config_defaults()
        st.session_state["cfg_openai_api_key"] = "user-typed-key-1"
        assert save_config() is True
        assert "cfg_openai_cloud_key" in manager.explicit_keys()

        monkeypatch.setenv("OPENAI_API_KEY", "rotated-openai-key-2")
        assert _load_llm_settings()[2] == "user-typed-key-1"
    finally:
        st.session_state.clear()


def test_legacy_save_rejects_a_provider_key_shorter_than_8_characters(manager, monkeypatch):
    import streamlit as st

    from app.ui.config_ui import save_config

    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    st.session_state.clear()
    try:
        st.session_state["cfg_vt"] = "ABC"
        st.session_state["cfg_osint_top_ips"] = 10

        assert save_config() is False
        assert "at least 8" in st.session_state.get("_save_config_error", "")
        assert manager.load()["cfg_vt_key"] == ""
        stored = manager.config_path.read_text() if manager.config_path.exists() else ""
        assert "ABC" not in stored
        assert "cfg_osint_top_ips" not in manager.explicit_keys()
    finally:
        st.session_state.clear()


def test_set_of_the_default_provider_still_beats_the_environment(manager, monkeypatch):
    """A real user choice of lmstudio stays explicit after another setting is saved."""
    manager.set("cfg_llm_provider", "lmstudio")
    manager.set("cfg_osint_top_ips", 10)
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_UNLIMITED_CONTEXT", "true")

    provider, _base, _key, _model, _language, _context, unlimited, _auth = _load_llm_settings()

    assert provider == "lmstudio"
    # Unlimited context was never set by the user, so the environment still applies.
    assert unlimited is True
    assert "cfg_llm_provider" in manager.explicit_keys()
    assert "cfg_llm_unlimited_context" not in manager.explicit_keys()


def test_saved_subscription_auth_ignores_the_environment_key(manager, monkeypatch):
    manager.save(
        {
            "cfg_llm_provider": "anthropic",
            "cfg_anthropic_auth_mode": "subscription",
            "cfg_anthropic_subscription_model": "sonnet",
            "cfg_anthropic_key": "sk-ant-stored",
        }
    )
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-env")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-from-env")
    monkeypatch.setenv("LLM_PROVIDER", "openai")

    provider, base_url, api_key, model, _language, _context, _unlimited, auth_mode = _load_llm_settings()

    assert (provider, base_url, api_key, model, auth_mode) == ("anthropic", "", "", "sonnet", "subscription")
    assert "sk-ant-env" not in (api_key, model)
    assert "sk-ant-stored" not in (api_key, model)
