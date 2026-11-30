"""Workbench run overrides and saved policy default."""

from __future__ import annotations

from app.web import app as web_app


def test_workbench_options_default_to_offline(monkeypatch):
    monkeypatch.setattr(web_app, "get_config_manager", lambda: type("Config", (), {"load": lambda self: {}})())
    options = web_app._pipeline_options(True)
    assert options["egress_policy"] == "offline"
    assert options["osint_enabled"] is False
    assert options["llm_enabled"] is True  # local LLM remains eligible


def test_workbench_policy_override_takes_precedence(monkeypatch):
    monkeypatch.setattr(
        web_app,
        "get_config_manager",
        lambda: type("Config", (), {"load": lambda self: {"cfg_egress_policy": "intel-only"}})(),
    )
    options = web_app._pipeline_options(True, "full")
    assert options["egress_policy"] == "full"
    assert options["osint_enabled"] is True


def test_invalid_saved_policy_fails_closed(monkeypatch):
    monkeypatch.setattr(
        web_app,
        "get_config_manager",
        lambda: type("Config", (), {"load": lambda self: {"cfg_egress_policy": "unrestricted"}})(),
    )
    options = web_app._pipeline_options(True)
    assert options["egress_policy"] == "offline"
    assert options["osint_enabled"] is False
