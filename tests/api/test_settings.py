# tests/api/test_settings.py
"""Tests for API settings module."""

from __future__ import annotations

import pytest

from app.api.settings import APISettings, NoKeysConfiguredError


def test_loads_main_key_from_env(monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "sekret")
    monkeypatch.delenv("PCAP_HUNTER_FEED_KEY", raising=False)
    s = APISettings.from_env()
    assert s.main_key == "sekret"
    assert s.feed_key is None


def test_loads_both_keys(monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "main")
    monkeypatch.setenv("PCAP_HUNTER_FEED_KEY", "feed")
    s = APISettings.from_env()
    assert s.main_key == "main"
    assert s.feed_key == "feed"


def test_allows_no_env_keys_when_db_keys_may_exist(monkeypatch):
    """Env-var keys are optional when DB-backed keys might exist."""
    monkeypatch.delenv("PCAP_HUNTER_API_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_FEED_KEY", raising=False)
    s = APISettings.from_env()
    assert s.main_key is None
    assert s.feed_key is None


def test_max_pcap_bytes_default_2gb(monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "x")
    s = APISettings.from_env()
    assert s.max_pcap_bytes == 2 * 1024 * 1024 * 1024


def test_env_overrides(monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "x")
    monkeypatch.setenv("PCAP_HUNTER_API_PORT", "9000")
    monkeypatch.setenv("PCAP_HUNTER_API_QUEUE_DEPTH", "50")
    monkeypatch.setenv("PCAP_HUNTER_API_REQUIRE_HTTPS", "true")
    s = APISettings.from_env()
    assert s.port == 9000
    assert s.queue_depth == 50
    assert s.require_https is True


def test_create_app_refuses_start_without_any_auth(monkeypatch, tmp_path):
    """create_app() raises NoKeysConfiguredError when no auth sources exist."""
    monkeypatch.delenv("PCAP_HUNTER_API_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_FEED_KEY", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "t.db"))

    from app.api.deps import get_key_repo, get_queue, get_rate_limiter, get_repo, get_settings, get_usage_tracker

    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()
    get_key_repo.cache_clear()
    get_rate_limiter.cache_clear()
    get_usage_tracker.cache_clear()

    from app.api.app import create_app

    with pytest.raises(NoKeysConfiguredError):
        create_app()

    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()
    get_key_repo.cache_clear()
    get_rate_limiter.cache_clear()
    get_usage_tracker.cache_clear()


class TestDefaultWorkerCount:
    """Container-aware default worker sizing from cgroup v2 CPU + memory limits (B8)."""

    def test_docker_compose_limit_2cpu_4g_yields_1_worker(self, tmp_path, monkeypatch):
        from app.services import job_capacity as settings_mod

        (tmp_path / "cpu.max").write_text("200000 100000\n", encoding="utf-8")
        (tmp_path / "memory.max").write_text(f"{4 * 1024**3}\n", encoding="utf-8")
        monkeypatch.setattr(settings_mod, "_available_host_cpus", lambda: 16)

        assert settings_mod.default_worker_count(cgroup_dir=tmp_path) == 1

    def test_memory_limit_caps_workers_below_cpu_quota(self, tmp_path, monkeypatch):
        from app import config as C
        from app.services import job_capacity as settings_mod

        assert int(1.5 * 1024**3) == C.WORKER_MEMORY_BUDGET_BYTES
        (tmp_path / "cpu.max").write_text("800000 100000\n", encoding="utf-8")  # 8 CPUs -> 4 by CPU
        (tmp_path / "memory.max").write_text(f"{4 * 1024**3}\n", encoding="utf-8")  # 4 GiB // 1.5 GiB -> 2
        monkeypatch.setattr(settings_mod, "_available_host_cpus", lambda: 16)

        assert settings_mod.default_worker_count(cgroup_dir=tmp_path) == 2

    def test_tight_memory_limit_clamps_to_minimum_one(self, tmp_path, monkeypatch):
        from app.services import job_capacity as settings_mod

        (tmp_path / "cpu.max").write_text("800000 100000\n", encoding="utf-8")
        (tmp_path / "memory.max").write_text(f"{512 * 1024**2}\n", encoding="utf-8")  # 512 MiB
        monkeypatch.setattr(settings_mod, "_available_host_cpus", lambda: 16)

        assert settings_mod.default_worker_count(cgroup_dir=tmp_path) == 1

    def test_unlimited_cgroup_max_falls_back_to_host_cpus(self, tmp_path, monkeypatch):
        from app.services import job_capacity as settings_mod

        (tmp_path / "cpu.max").write_text("max 100000\n", encoding="utf-8")
        (tmp_path / "memory.max").write_text("max\n", encoding="utf-8")
        monkeypatch.setattr(settings_mod, "_available_host_cpus", lambda: 12)

        assert settings_mod.default_worker_count(cgroup_dir=tmp_path) == 6

    def test_unlimited_cpu_with_numeric_memory_still_applies_memory_cap(self, tmp_path, monkeypatch):
        from app.services import job_capacity as settings_mod

        (tmp_path / "cpu.max").write_text("max 100000\n", encoding="utf-8")
        (tmp_path / "memory.max").write_text(f"{4 * 1024**3}\n", encoding="utf-8")
        monkeypatch.setattr(settings_mod, "_available_host_cpus", lambda: 12)

        assert settings_mod.default_worker_count(cgroup_dir=tmp_path) == 2

    def test_missing_cgroup_dir_falls_back_to_host_cpus(self, tmp_path, monkeypatch):
        from app.services import job_capacity as settings_mod

        monkeypatch.setattr(settings_mod, "_available_host_cpus", lambda: 8)
        assert settings_mod.default_worker_count(cgroup_dir=tmp_path / "nonexistent") == 4

    def test_fractional_cpu_quota_and_malformed_files_handled_safely(self, tmp_path, monkeypatch):
        from app.services import job_capacity as settings_mod

        monkeypatch.setattr(settings_mod, "_available_host_cpus", lambda: 8)
        (tmp_path / "cpu.max").write_text("50000 100000\n", encoding="utf-8")  # 0.5 CPU
        (tmp_path / "memory.max").write_text("not-a-number\n", encoding="utf-8")
        assert settings_mod.default_worker_count(cgroup_dir=tmp_path) == 1

        (tmp_path / "cpu.max").write_text("200000 0\n", encoding="utf-8")  # invalid period
        assert settings_mod.default_worker_count(cgroup_dir=tmp_path) == 4

    def test_explicit_api_workers_env_var_wins(self, monkeypatch):
        from app.services import job_capacity as settings_mod

        monkeypatch.setattr(settings_mod, "default_worker_count", lambda: 1)
        monkeypatch.setenv("PCAP_HUNTER_API_WORKERS", "5")
        assert APISettings.from_env().workers == 5

    def test_api_settings_uses_default_worker_count_when_env_unset(self, monkeypatch):
        from app.services import job_capacity as settings_mod

        monkeypatch.delenv("PCAP_HUNTER_API_WORKERS", raising=False)
        monkeypatch.setattr(settings_mod, "default_worker_count", lambda: 3)
        assert APISettings.from_env().workers == 3
