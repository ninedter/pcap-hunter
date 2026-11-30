"""The per-run network policy must fail closed without DNS resolution."""

from __future__ import annotations

import socket

import pytest

from app.security.egress import EgressKind, EgressPolicy, allows, defang_report_text, is_local_llm_endpoint


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        (EgressPolicy.OFFLINE, (False, False, False)),
        (EgressPolicy.INTEL_ONLY, (True, True, False)),
        (EgressPolicy.FULL, (True, True, True)),
    ],
)
def test_policy_matrix(policy, expected):
    assert tuple(allows(policy, kind) for kind in (EgressKind.RDNS, EgressKind.OSINT, EgressKind.CLOUD_LLM)) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://localhost:1234/v1", True),
        ("http://127.0.0.1:1234/v1", True),
        ("http://host.docker.internal:1234/v1", True),
        ("http://192.168.1.4:1234/v1", True),
        ("http://10.1.2.3:1234/v1", True),
        ("http://172.16.0.1:1234/v1", True),
        ("http://[fc00::1]:1234/v1", True),
        ("http://[::1]:1234/v1", True),
        ("https://api.openai.com/v1", False),
        ("http://169.254.169.254/v1", False),
        ("http://example.com/v1", False),
        ("http://localhost.evil.example/v1", False),
        ("file:///tmp/model", False),
        ("http://user@localhost:1234/v1", False),
        ("", False),
    ],
)
def test_local_endpoint_classification_does_not_resolve_dns(monkeypatch, url, expected):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: pytest.fail("DNS lookup"))
    assert is_local_llm_endpoint(url) is expected


def test_invalid_policy_fails_closed():
    with pytest.raises(ValueError):
        allows("unknown", EgressKind.OSINT)


def test_report_text_defangs_urls_domains_and_ips():
    source = "See [advisory](https://example.com/a) and http://bad.example/x from 8.8.8.8 or 2001:db8::1."
    rendered = defang_report_text(source)
    assert "https://" not in rendered
    assert "http://" not in rendered
    assert "example[.]com" in rendered
    assert "hxxp://bad[.]example" in rendered
    assert "8[.]8[.]8[.]8" in rendered
    assert "2001[:]db8" in rendered


def test_report_text_defangs_compressed_ipv6_literals():
    rendered = defang_report_text("loopback ::1 and network 2001:db8:: remain visible")
    assert "[:][:]1" in rendered
    assert "2001[:]db8[:][:]" in rendered


def test_llm_factory_refuses_cloud_before_client_creation(monkeypatch):
    from app.llm import providers
    from app.security.egress import EgressDenied

    monkeypatch.setattr(providers, "_synthesize_openai", lambda **kwargs: pytest.fail("client created"))
    with pytest.raises(EgressDenied):
        providers.synthesize_report(
            "openai", base_url="", api_key="key", model="model", context={}, egress_policy="offline"
        )
    with pytest.raises(EgressDenied):
        providers.synthesize_report(
            "openai",
            base_url="",
            api_key="key",
            model="model",
            context={},
            auth_mode="subscription",
            egress_policy="intel-only",
        )


def test_llm_factory_allows_explicit_local_openai_compatible_endpoint(monkeypatch):
    from app.llm import providers

    monkeypatch.setattr(providers, "_synthesize_openai", lambda **kwargs: "local report")
    assert (
        providers.synthesize_report(
            "openai",
            base_url="http://192.168.1.4:1234/v1",
            api_key="local",
            model="model",
            context={},
            egress_policy="offline",
        )
        == "local report"
    )
