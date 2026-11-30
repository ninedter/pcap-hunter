"""Worker egress policy tests using production-shaped pipeline results."""

from __future__ import annotations

import json
import shutil
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import requests

import app.api.queue as queue_mod
from app.pipeline.progress import CallbackProgress
from app.pipeline.runner import PipelineOptions, PipelineResult, run_pipeline
from app.security.egress import EgressDenied, EgressPolicy


class _StageRepo:
    def update_job_stage(self, *args, **kwargs):
        return None

    def complete_job_stage(self, *args, **kwargs):
        return None


def _result() -> PipelineResult:
    return PipelineResult(
        case_id="case0001",
        features={
            "artifacts": {"ips": ["8.8.8.8", "1.1.1.1", "10.0.0.1"], "domains": ["example.com"]},
            "flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "count": 10}],
        },
    )


def test_legacy_streamlit_jobs_retain_cloud_behavior_unless_policy_is_explicit():
    assert queue_mod._effective_egress_policy({"_origin": "streamlit", "llm_enabled": True}) is EgressPolicy.FULL
    assert (
        queue_mod._effective_egress_policy({"_origin": "streamlit", "egress_policy": "offline"}) is EgressPolicy.OFFLINE
    )


def test_offline_worker_stages_never_attempt_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("offline worker attempted network egress")

    monkeypatch.setattr(socket, "gethostbyaddr", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(queue_mod, "_load_osint_keys", forbidden)
    monkeypatch.setattr(queue_mod, "osint_enrich", forbidden)
    monkeypatch.setattr(
        queue_mod, "_load_llm_settings", lambda: ("anthropic", "", "key", "model", "en", 32000, False, "subscription")
    )
    monkeypatch.setattr("app.llm.providers.synthesize_report", forbidden)
    result = _result()
    opts = {"egress_policy": "offline", "osint_enabled": True, "llm_enabled": True}
    assert queue_mod._run_osint_stage(result, opts, "j1", _StageRepo()) == {"ips": {}, "domains": {}, "ja3": {}}
    queue_mod._run_llm_stage(result, opts, "j1", _StageRepo(), {}, None)
    assert result.capture_metrics["egress"]["policy"] == "offline"
    assert result.capture_metrics["egress"]["rdns"]["lookups"] == 0


def test_cloud_llm_is_rejected_before_synthesis(monkeypatch):
    from app.llm import providers

    monkeypatch.setattr(
        queue_mod, "_load_llm_settings", lambda: ("openai", "", "key", "model", "en", 32000, False, "api_key")
    )
    monkeypatch.setattr(providers, "synthesize_report", lambda *args, **kwargs: pytest.fail("cloud synthesis"))
    result = _result()
    queue_mod._run_llm_stage(result, {"egress_policy": "intel-only", "llm_enabled": True}, "j1", _StageRepo(), {}, None)
    assert queue_mod.WARNING_CLOUD_LLM_BLOCKED in result.warnings
    assert result.capture_metrics["egress"]["llm"] == {
        "provider": "openai",
        "endpoint_class": "cloud",
        "attempted": False,
        "blocked": True,
    }


def test_redirect_block_keeps_llm_receipt_truthful(monkeypatch):
    from app.llm import providers

    monkeypatch.setattr(
        queue_mod,
        "_load_llm_settings",
        lambda: ("lmstudio", "http://127.0.0.1:1234/v1", "local", "model", "en", 32000, False, "api_key"),
    )

    def blocked_redirect(*args, **kwargs):
        raise EgressDenied("Cloud redirect blocked")

    monkeypatch.setattr(providers, "synthesize_report", blocked_redirect)
    result = _result()
    queue_mod._run_llm_stage(result, {"egress_policy": "offline", "llm_enabled": True}, "j1", _StageRepo(), {}, None)
    assert result.capture_metrics["egress"]["llm"] == {
        "provider": "lmstudio",
        "endpoint_class": "local",
        "attempted": True,
        "blocked": True,
    }
    assert queue_mod.WARNING_CLOUD_LLM_BLOCKED in result.warnings
    assert queue_mod.WARNING_LLM_FAILED not in result.warnings
    assert "llm" not in result.stages_run


def test_osint_request_receipt_survives_provider_stage_failure(monkeypatch):
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"VT_KEY": "configured"})

    def failing_enrich(*args, on_request, **kwargs):
        on_request("vt")
        raise RuntimeError("provider stage failed")

    monkeypatch.setattr(queue_mod, "osint_enrich", failing_enrich)
    monkeypatch.setattr(
        queue_mod, "_bounded_rdns", lambda ips: ({}, {"lookups": 0, "skipped": 0, "cache_hits": 0, "timeouts": 0})
    )
    result = _result()
    queue_mod._run_osint_stage(result, {"egress_policy": "intel-only", "osint_enabled": True}, "j1", _StageRepo())
    assert result.capture_metrics["egress"]["osint_requests"] == {"vt": 1}
    assert queue_mod.WARNING_OSINT_FAILED in result.warnings


def test_rdns_top_n_and_timeout_breaker(monkeypatch):
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {})
    monkeypatch.setattr(queue_mod.C, "RDNS_MAX_IPS", 1)
    monkeypatch.setattr(
        "app.pipeline.rdns_cache.get_rdns_cache",
        lambda: type("Cache", (), {"get_batch": lambda self, ips: {}, "set_batch": lambda self, rows: None})(),
    )
    seen = []

    def lookup(ip):
        seen.append(ip)
        return ("dns.google", [], [ip])

    monkeypatch.setattr(socket, "gethostbyaddr", lookup)
    result = _result()
    output = queue_mod._run_osint_stage(
        result, {"egress_policy": "intel-only", "osint_enabled": True}, "j1", _StageRepo()
    )
    assert seen == ["8.8.8.8"]
    assert output["ips"]["8.8.8.8"]["ptr"] == "dns.google"
    assert result.capture_metrics["egress"]["rdns"]["skipped"] == 1


def test_explicit_intel_policy_enables_bounded_rdns_without_legacy_flag(monkeypatch):
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {})
    monkeypatch.setattr(
        "app.pipeline.rdns_cache.get_rdns_cache",
        lambda: type("Cache", (), {"get_batch": lambda self, ips: {}, "set_batch": lambda self, rows: None})(),
    )
    seen = []
    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: (seen.append(ip) or "dns.google", [], [ip]))
    result = _result()
    queue_mod._run_osint_stage(result, {"egress_policy": "intel-only"}, "j1", _StageRepo())
    assert seen == ["8.8.8.8", "1.1.1.1"]


def test_rdns_stops_after_consecutive_timeouts(monkeypatch):
    monkeypatch.setattr(queue_mod.C, "RDNS_MAX_IPS", 5)
    monkeypatch.setattr(queue_mod.C, "RDNS_LOOKUP_TIMEOUT_SECONDS", 0.005)
    monkeypatch.setattr(queue_mod.C, "RDNS_TIMEOUT_BREAKER", 2)
    monkeypatch.setattr(
        "app.pipeline.rdns_cache.get_rdns_cache", lambda: type("Cache", (), {"get_batch": lambda self, ips: {}})()
    )
    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: (time.sleep(0.05), [], [ip]))
    _, coverage = queue_mod._bounded_rdns(["8.8.8.8", "1.1.1.1", "9.9.9.9", "4.4.4.4"])
    assert coverage["lookups"] == 2
    assert coverage["timeouts"] == 2
    assert coverage["skipped"] == 2


def test_rdns_budget_skips_lookups_and_failed_duplicates_are_not_retried(monkeypatch):
    monkeypatch.setattr(
        "app.pipeline.rdns_cache.get_rdns_cache",
        lambda: type("Cache", (), {"get_batch": lambda self, ips: {}})(),
    )
    seen = []

    def lookup(ip):
        seen.append(ip)
        raise OSError("no PTR")

    monkeypatch.setattr(socket, "gethostbyaddr", lookup)
    _, coverage = queue_mod._bounded_rdns(["8.8.8.8", "8.8.8.8"])
    assert seen == ["8.8.8.8"]
    assert coverage["lookups"] == 1

    monkeypatch.setattr(queue_mod.C, "RDNS_TOTAL_BUDGET_SECONDS", 0)
    seen.clear()
    _, coverage = queue_mod._bounded_rdns(["8.8.8.8", "1.1.1.1"])
    assert seen == []
    assert coverage["lookups"] == 0
    assert coverage["skipped"] == 2


def test_rdns_hung_lookup_saturates_shared_pool_across_runs(monkeypatch):
    monkeypatch.setattr(queue_mod.C, "RDNS_LOOKUP_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(queue_mod.C, "RDNS_TOTAL_BUDGET_SECONDS", 0.02)
    monkeypatch.setattr(queue_mod, "_rdns_slots", threading.BoundedSemaphore(1), raising=False)
    monkeypatch.setattr(
        "app.pipeline.rdns_cache.get_rdns_cache",
        lambda: type("Cache", (), {"get_batch": lambda self, ips: {}})(),
    )
    started = threading.Event()
    release = threading.Event()
    seen = []

    def held_lookup(ip):
        seen.append(ip)
        started.set()
        release.wait(timeout=2)
        return ("ptr.example", [], [ip])

    monkeypatch.setattr(socket, "gethostbyaddr", held_lookup)
    try:
        _, first = queue_mod._bounded_rdns(["8.8.8.8"])
        assert started.wait(timeout=1)
        _, second = queue_mod._bounded_rdns(["1.1.1.1"])
        assert first["timeouts"] == 1
        assert second["lookups"] == 0
        assert second["skipped"] == 1
        assert seen == ["8.8.8.8"]
    finally:
        release.set()


def test_offline_headless_pipeline_and_worker_stages_make_no_dns_or_http(monkeypatch):
    """Network traps surround the runner and both worker egress stages."""
    from pathlib import Path

    def forbidden(*args, **kwargs):
        pytest.fail("offline analysis attempted DNS or HTTP")

    for name in ("getaddrinfo", "gethostbyaddr", "create_connection"):
        monkeypatch.setattr(socket, name, forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", forbidden)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)
    monkeypatch.setattr(queue_mod, "_load_osint_keys", forbidden)
    monkeypatch.setattr(
        queue_mod, "_load_llm_settings", lambda: ("openai", "", "key", "model", "en", 32000, False, "api_key")
    )
    fixture = Path(__file__).parents[1] / "fixtures" / "tiny.pcap"
    opts = PipelineOptions(
        egress_policy="offline",
        osint_enabled=True,
        llm_enabled=True,
        do_pyshark=False,
        do_zeek=False,
        do_carve=False,
        do_yara=False,
        pre_count=False,
    )
    result = run_pipeline(str(fixture), "offline-case", opts, CallbackProgress(lambda event: None))
    assert queue_mod._run_osint_stage(result, vars(opts), "j1", _StageRepo()) == {"ips": {}, "domains": {}, "ja3": {}}
    queue_mod._run_llm_stage(result, vars(opts), "j1", _StageRepo(), {}, None)
    assert queue_mod.WARNING_CLOUD_LLM_BLOCKED in result.warnings


@pytest.mark.skipif(not shutil.which("tshark") or not shutil.which("zeek"), reason="tshark and zeek required")
def test_offline_real_parser_pipeline_and_worker_stages_make_no_python_network_calls(monkeypatch, tmp_path):
    """Exercise real parser children and assert their DNS controls."""

    from app.pipeline import pcap_count, pyshark_pass, tls_certs, zeek
    from app.utils import common

    monkeypatch.delenv("ZEEK_DNS_FAKE", raising=False)
    wrappers = {}
    logs = {}
    for tool in ("tshark", "zeek"):
        binary = shutil.which(tool)
        log = tmp_path / f"{tool}-children.jsonl"
        wrapper = tmp_path / f"{tool}-record"
        wrapper.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            f"with open({str(log)!r}, 'a', encoding='utf-8') as output:\n"
            "    output.write(json.dumps({'argv': sys.argv[1:], "
            "'env': {'ZEEK_DNS_FAKE': os.getenv('ZEEK_DNS_FAKE')}}) + '\\n')\n"
            f"os.execv({binary!r}, [{binary!r}, *sys.argv[1:]])\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        wrappers[tool] = str(wrapper)
        logs[tool] = log
    for module in (common, pcap_count, pyshark_pass, tls_certs, zeek):
        original = module.find_bin

        def recording_find_bin(name, env_key="", cfg_key="", *, original=original):
            if name in wrappers:
                return wrappers[name]
            if name == "capinfos":
                return None  # exercise the TShark packet-count fallback too
            return original(name, env_key=env_key, cfg_key=cfg_key)

        monkeypatch.setattr(module, "find_bin", recording_find_bin)

    def forbidden(*args, **kwargs):
        pytest.fail("offline parser or worker attempted Python DNS or HTTP")

    for name in ("getaddrinfo", "gethostbyaddr", "create_connection"):
        monkeypatch.setattr(socket, name, forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", forbidden)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)
    monkeypatch.setattr(queue_mod, "_load_osint_keys", forbidden)
    monkeypatch.setattr(
        queue_mod, "_load_llm_settings", lambda: ("openai", "", "key", "model", "en", 32000, False, "api_key")
    )
    monkeypatch.setattr(queue_mod.C, "ZEEK_DIR", tmp_path / "zeek")
    monkeypatch.setattr(queue_mod.C, "CARVE_DIR", tmp_path / "carved")
    fixture = Path(__file__).parents[1] / "fixtures" / "tiny.pcap"
    opts = PipelineOptions(egress_policy="offline", osint_enabled=True, llm_enabled=True)
    result = run_pipeline(str(fixture), "offline-parser-case", opts, CallbackProgress(lambda event: None))
    assert result.packet_count == 20
    assert "pcap_count" in result.stages_run
    assert "pyshark_pass" in result.stages_run
    assert "zeek" in result.stages_run
    assert "carve" in result.stages_run
    children = {
        tool: [json.loads(row) for row in log.read_text(encoding="utf-8").splitlines()] for tool, log in logs.items()
    }
    # Packet count fallback, flow pass, and one capture read for TLS and carve.
    assert len(children["tshark"]) == 3
    assert (
        sum(
            "tls.handshake.certificate" in row["argv"] and "http.file_data" in row["argv"] for row in children["tshark"]
        )
        == 1
    )
    assert children["zeek"]  # the JSON path ran with the real parser
    assert all("-n" in row["argv"] for row in children["tshark"]), children["tshark"]
    assert all("-r" in row["argv"] for row in children["zeek"]), children["zeek"]
    assert all(row["env"]["ZEEK_DNS_FAKE"] == "1" for rows in children.values() for row in rows), children
    queue_mod._run_osint_stage(result, vars(opts), "j1", _StageRepo())
    queue_mod._run_llm_stage(result, vars(opts), "j1", _StageRepo(), {}, None)
    assert result.capture_metrics["egress"]["rdns"]["lookups"] == 0
    assert result.capture_metrics["egress"]["osint_requests"] == {}
    assert queue_mod.WARNING_CLOUD_LLM_BLOCKED in result.warnings
