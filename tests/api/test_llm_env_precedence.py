"""Saved LLM settings beat environment variables, which beat built-in defaults.

Regression: ConfigManager.load() merges DEFAULT_CONFIG, so a truthy default such
as cfg_llm_provider="lmstudio" used to hide LLM_PROVIDER and the other LLM env
vars. Precedence is explicit file key, then env, then the built-in default.
"""

from __future__ import annotations

import pytest

from app.api.queue import _load_llm_settings
from app.utils.config_manager import DEFAULT_CONFIG, ConfigManager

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
