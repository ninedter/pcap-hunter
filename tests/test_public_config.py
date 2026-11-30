"""public_config must hide every key in SENSITIVE_KEYS, not a private copy of the set."""

from __future__ import annotations

import json

from app.utils.config_manager import SENSITIVE_KEYS, ConfigManager
from app.web.state import public_config


def test_every_sensitive_key_is_configured_but_absent_from_public_config(tmp_path, monkeypatch):
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
    sentinel = "cfg_probe_only_secret"
    assert sentinel not in SENSITIVE_KEYS
    SENSITIVE_KEYS.add(sentinel)
    try:
        secrets = {key: f"secret-value-{key}" for key in SENSITIVE_KEYS}
        manager = ConfigManager(tmp_path / "settings.json")
        manager.save({**secrets, "cfg_llm_language": "Deutsch"})
        monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)

        body = public_config()
    finally:
        SENSITIVE_KEYS.discard(sentinel)

    rendered = json.dumps(body)
    for key, secret in secrets.items():
        assert secret not in rendered
        assert key not in body
        assert body["configured_providers"][key] is True
    assert body["cfg_llm_language"] == "Deutsch"
    assert sentinel not in body
