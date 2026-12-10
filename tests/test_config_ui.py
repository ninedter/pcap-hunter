"""Tests for the legacy Config tab (app/ui/config_ui.py).

Regression coverage for provider-scoped model pickers:
- "Fetch Models" under the OpenAI provider must populate a picker in the
  OpenAI section (and the chosen model must land in ``cfg_openai_model``).
- Models fetched for one provider must never appear in another provider's
  picker (the original bug: a shared ``available_models`` session key let
  OpenAI's fetched models show up in the LM Studio selectbox).

Uses Streamlit's AppTest harness; ``fetch_models`` is patched so no network
calls are made.
"""

import json
import sys
from unittest.mock import MagicMock, patch

import pytest
from streamlit.testing.v1 import AppTest

from app.llm import providers as llm_providers
from app.utils.config_manager import ConfigManager

FAKE_OPENAI_MODELS = ["gpt-4.1", "gpt-4.1-mini", "o4-mini"]
FAKE_LM_MODELS = ["qwen2.5-7b-instruct", "llama-3.1-8b-instruct"]


@pytest.fixture(autouse=True)
def restore_main_module(monkeypatch):
    """Undo AppTest's synthetic __main__ before later tests spawn child processes."""
    monkeypatch.setitem(sys.modules, "__main__", sys.modules["__main__"])


@pytest.fixture(autouse=True)
def manager(monkeypatch, tmp_path):
    manager = ConfigManager(tmp_path / "config.json")
    manager.set("cfg_egress_policy", "full")
    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    monkeypatch.setattr("app.ui.layout.get_config_manager", lambda: manager, raising=False)
    return manager


def _llm_integration_app():
    from app.ui.config_ui import _render_llm_integration

    _render_llm_integration()


def _config_tab_app():
    from app.ui.config_ui import render_config_tab

    render_config_tab()


def _make_app() -> AppTest:
    return AppTest.from_function(_llm_integration_app, default_timeout=30)


def _select_provider(at: AppTest, provider: str) -> None:
    at.radio(key="widget_llm_provider").set_value(provider).run()


def _fetch_button(at: AppTest):
    buttons = [b for b in at.button if b.label == "Fetch Models"]
    assert len(buttons) == 1, f"expected exactly one Fetch Models button, found {len(buttons)}"
    return buttons[0]


def _pickers_with_options(at: AppTest, options: list[str]) -> list:
    return [sb for sb in at.selectbox if list(sb.options) == options]


@pytest.mark.parametrize(
    ("policy", "provider", "label", "operation"),
    [
        ("offline", "lmstudio", "Test Connection", "llm_providers.probe_provider"),
        ("offline", "lmstudio", "Fetch Models", "fetch_models"),
        ("intel-only", "openai", "Test Connection", "llm_providers.probe_provider"),
        ("intel-only", "openai", "Fetch Models", "fetch_models"),
        ("intel-only", "anthropic", "Test Connection", "llm_providers.probe_provider"),
    ],
)
def test_legacy_llm_actions_respect_egress_policy(monkeypatch, manager, policy, provider, label, operation):
    manager.set("cfg_egress_policy", policy)
    at = _make_app()
    at.run()
    _select_provider(at, provider)
    call = MagicMock(return_value=["model"] if label == "Fetch Models" else (True, "Connection OK"))
    monkeypatch.setattr(f"app.ui.config_ui.{operation}", call)

    next(button for button in at.button if button.label == label).click().run()

    assert any("egress policy" in error.value for error in at.error)
    call.assert_not_called()


def _osint_settings_app():
    from app.ui.config_ui import render_config_tab

    render_config_tab()


@pytest.mark.parametrize("policy", ["offline", "intel-only"])
def test_legacy_test_providers_respects_egress_policy(monkeypatch, manager, policy):
    manager.set("cfg_egress_policy", policy)
    probe = MagicMock(return_value=[{"provider": "VirusTotal", "status": "ok"}])
    monkeypatch.setattr("app.ui.config_ui.probe_providers", probe)
    at = AppTest.from_function(_osint_settings_app, default_timeout=30).run()

    next(button for button in at.button if button.label == "Test Providers").click().run()

    if policy == "offline":
        assert any("offline egress policy" in error.value for error in at.error)
        probe.assert_not_called()
    else:
        probe.assert_called_once()
        assert any("VirusTotal" in message.value for message in at.success)


def _whois_app():
    from app.ui.layout import show_whois_dialog

    show_whois_dialog("example.com")


@pytest.mark.parametrize("policy", ["offline", "intel-only"])
def test_legacy_whois_dialog_respects_egress_policy(monkeypatch, manager, policy):
    manager.set("cfg_egress_policy", policy)
    lookup = MagicMock(return_value={"domain_name": "example.com"})
    monkeypatch.setattr("app.utils.common.get_whois_info", lookup)

    at = AppTest.from_function(_whois_app, default_timeout=30).run()

    assert not at.exception
    if policy == "offline":
        assert any("offline egress policy" in error.value for error in at.error)
        lookup.assert_not_called()
    else:
        lookup.assert_called_once_with("example.com")


@pytest.mark.parametrize(
    ("saved_profile", "warns"),
    [
        ({}, True),
        ({"cfg_detection_profile": None}, True),
        ({"cfg_detection_profile": 42}, True),
        ({"cfg_detection_profile": "profile-missing-for-reload-test"}, True),
        ({"cfg_detection_profile": "default", "_explicit_keys": ["cfg_detection_profile", 42]}, False),
    ],
    ids=["missing", "null", "wrong-type", "unavailable", "other-explicit-metadata"],
)
def test_load_config_applies_other_settings_when_profile_is_invalid(tmp_path, monkeypatch, saved_profile, warns):
    from app.utils.config_manager import ConfigManager

    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_DETECTION_PROFILE", "environment-profile")
    manager = ConfigManager(tmp_path / "settings.json")
    manager.config_path.write_text(
        json.dumps(
            {
                "_explicit_keys": ["cfg_detection_profile"],
                "cfg_osint_top_ips": 19,
                "cfg_llm_context_window": 16_000,
                **saved_profile,
            }
        )
    )
    monkeypatch.setattr("app.ui.config_ui.get_config_manager", lambda: manager)
    monkeypatch.setattr("app.utils.common.find_bin", lambda *args, **kwargs: "/usr/bin/true")

    at = AppTest.from_function(_config_tab_app, default_timeout=30)
    at.session_state["cfg_detection_profile"] = "triage"
    at.session_state["cfg_osint_top_ips"] = 8
    at.session_state["cfg_llm_context_window"] = 32_000
    at.run()
    next(button for button in at.button if button.label == "Load Config").click().run()

    assert not at.exception
    assert at.session_state["cfg_osint_top_ips"] == 19
    assert at.slider(key="cfg_llm_context_window").value == 16_000
    assert at.session_state["cfg_detection_profile"] == "default"
    assert any(message.value == "Config loaded!" for message in at.success)
    assert any("Using the default detection profile." in warning.value for warning in at.warning) is warns


def test_legacy_whois_dialog_shows_registry_result_with_registrar_warning(monkeypatch, manager):
    manager.set("cfg_egress_policy", "intel-only")
    lookup = MagicMock(
        return_value={
            "domain_name": "example.com",
            "registrar": "Example Registrar",
            "registrar_lookup_status": "failed",
        }
    )
    monkeypatch.setattr("app.utils.common.get_whois_info", lookup)

    at = AppTest.from_function(_whois_app, default_timeout=30).run()

    assert not at.exception
    assert any("Registrar lookup failed" in message.value for message in at.warning)
    assert next(field.value for field in at.text_input if field.label == "Registrar") == "Example Registrar"


class TestOpenAIModelPicker:
    def test_fetch_populates_openai_picker(self):
        at = _make_app()
        at.run()
        _select_provider(at, llm_providers.PROVIDER_OPENAI)

        with patch("app.ui.config_ui.fetch_models", return_value=list(FAKE_OPENAI_MODELS)):
            _fetch_button(at).click().run()

        pickers = _pickers_with_options(at, FAKE_OPENAI_MODELS)
        assert pickers, "OpenAI section must render a model picker listing the fetched models"
        assert at.session_state["cfg_openai_model"] == FAKE_OPENAI_MODELS[0]

    def test_fetched_model_can_be_picked(self):
        at = _make_app()
        at.run()
        _select_provider(at, llm_providers.PROVIDER_OPENAI)

        with patch("app.ui.config_ui.fetch_models", return_value=list(FAKE_OPENAI_MODELS)):
            _fetch_button(at).click().run()

        pickers = _pickers_with_options(at, FAKE_OPENAI_MODELS)
        assert pickers, "OpenAI section must render a model picker listing the fetched models"
        pickers[0].select("o4-mini").run()
        assert at.session_state["cfg_openai_model"] == "o4-mini"

    def test_fetch_preselects_saved_model_when_in_list(self):
        at = _make_app()
        at.session_state["cfg_openai_model"] = "o4-mini"
        at.run()
        _select_provider(at, llm_providers.PROVIDER_OPENAI)

        with patch("app.ui.config_ui.fetch_models", return_value=list(FAKE_OPENAI_MODELS)):
            _fetch_button(at).click().run()

        pickers = _pickers_with_options(at, FAKE_OPENAI_MODELS)
        assert pickers, "OpenAI section must render a model picker listing the fetched models"
        assert pickers[0].value == "o4-mini"
        assert at.session_state["cfg_openai_model"] == "o4-mini"

    def test_without_fetch_falls_back_to_text_input(self):
        at = _make_app()
        at.run()
        _select_provider(at, llm_providers.PROVIDER_OPENAI)

        model_inputs = [ti for ti in at.text_input if ti.label == "Model"]
        assert model_inputs, "OpenAI section should offer a free-text model field before any fetch"


class TestProviderModelIsolation:
    def test_openai_fetch_does_not_leak_into_lmstudio_picker(self):
        at = _make_app()
        at.run()
        _select_provider(at, llm_providers.PROVIDER_OPENAI)

        with patch("app.ui.config_ui.fetch_models", return_value=list(FAKE_OPENAI_MODELS)):
            _fetch_button(at).click().run()

        _select_provider(at, llm_providers.PROVIDER_LMSTUDIO)
        leaked = [sb for sb in at.selectbox if set(FAKE_OPENAI_MODELS) & set(sb.options)]
        assert not leaked, "OpenAI models leaked into the LM Studio model picker"
        model_inputs = [ti for ti in at.text_input if ti.label == "Model name"]
        assert model_inputs, "LM Studio should fall back to its free-text model field when it has no fetched models"

    def test_lmstudio_fetch_does_not_leak_into_openai_picker(self):
        at = _make_app()
        at.run()
        _select_provider(at, llm_providers.PROVIDER_LMSTUDIO)

        with patch("app.ui.config_ui.fetch_models", return_value=list(FAKE_LM_MODELS)):
            _fetch_button(at).click().run()

        _select_provider(at, llm_providers.PROVIDER_OPENAI)
        leaked = [sb for sb in at.selectbox if set(FAKE_LM_MODELS) & set(sb.options)]
        assert not leaked, "LM Studio models leaked into the OpenAI model picker"
        model_inputs = [ti for ti in at.text_input if ti.label == "Model"]
        assert model_inputs, "OpenAI should fall back to its free-text model field when it has no fetched models"


class TestLMStudioModelPicker:
    def test_fetch_populates_lmstudio_picker(self):
        at = _make_app()
        at.run()
        _select_provider(at, llm_providers.PROVIDER_LMSTUDIO)

        with patch("app.ui.config_ui.fetch_models", return_value=list(FAKE_LM_MODELS)):
            _fetch_button(at).click().run()

        pickers = _pickers_with_options(at, FAKE_LM_MODELS)
        assert pickers, "LM Studio section must render a model picker listing the fetched models"
        assert at.session_state["cfg_lm_model"] == FAKE_LM_MODELS[0]


class TestContextWindowControl:
    def test_slider_defaults_to_32k_and_updates_session_state(self):
        at = _make_app()
        at.run()

        sliders = [slider for slider in at.slider if slider.label == "Model context window"]
        assert len(sliders) == 1
        assert sliders[0].value == 32_000

        sliders[0].set_value(1_000_000).run()
        assert at.session_state["cfg_llm_context_window"] == 1_000_000

    def test_unlimited_checkbox_disables_slider(self):
        at = _make_app()
        at.run()

        checkbox = at.checkbox(key="cfg_llm_unlimited_context")
        assert checkbox.label == "No context window limit"
        assert checkbox.value is False

        checkbox.set_value(True).run()

        slider = [slider for slider in at.slider if slider.label == "Model context window"][0]
        assert at.session_state["cfg_llm_unlimited_context"] is True
        assert slider.disabled is True


class TestReportLanguageControl:
    def test_picker_offers_the_backend_languages_and_shows_a_legacy_saved_value(self):
        from app.llm.client import LANGUAGE_ZH_TW, REPORT_LANGUAGES

        at = _make_app()
        at.session_state["cfg_lm_language"] = "Tradition Chinese (zh-tw)"  # saved by releases before the rename
        at.run()

        picker = at.selectbox(key="widget_lm_language")
        assert list(picker.options) == list(REPORT_LANGUAGES)
        assert picker.value == LANGUAGE_ZH_TW
