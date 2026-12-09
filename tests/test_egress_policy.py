"""The per-run network policy must fail closed without DNS resolution."""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import httpx
import pytest

from app.security.egress import (
    EgressDenied,
    EgressKind,
    EgressPolicy,
    allows,
    defang_report_text,
    is_local_llm_endpoint,
)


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


@pytest.mark.parametrize("prefix", ["a-" * 32_000, "a." * 16_000])
def test_defanging_long_dns_like_text_is_bounded(prefix):
    import time

    started = time.perf_counter()
    rendered = defang_report_text(prefix + " portal.example")
    assert time.perf_counter() - started < 0.8
    assert rendered == prefix + " portal[.]example"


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


def test_restricted_http_client_refuses_cloud_redirect_without_sending_report(monkeypatch):
    from app.security.egress import policy_http_client

    requests_seen = []

    def transport_request(self, request):
        requests_seen.append((str(request.url), request.content))
        if request.url.host == "127.0.0.1":
            return httpx.Response(307, headers={"location": "https://example.invalid/v1/chat/completions"})
        return httpx.Response(200, text="cloud request should never arrive")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", transport_request)
    with policy_http_client("offline") as client, pytest.raises(EgressDenied):
        client.post("http://127.0.0.1:1234/v1/chat/completions", content=b"capture evidence")
    assert requests_seen == [("http://127.0.0.1:1234/v1/chat/completions", b"capture evidence")]


def test_restricted_http_client_ignores_environment_proxy(monkeypatch):
    from app.security.egress import policy_http_client

    received = {"target": 0, "proxy": 0}

    def handler_for(kind):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                received[kind] += 1
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        return Handler

    target = ThreadingHTTPServer(("127.0.0.1", 0), handler_for("target"))
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), handler_for("proxy"))
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (target, proxy)]
    for thread in threads:
        thread.start()
    try:
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.server_port}")
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{proxy.server_port}")
        monkeypatch.setenv("NO_PROXY", "")
        with policy_http_client("offline") as client:
            response = client.post(f"http://127.0.0.1:{target.server_port}/v1", content=b"capture evidence")
        assert response.status_code == 200
        assert received == {"target": 1, "proxy": 0}
    finally:
        for server in (target, proxy):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2)


@pytest.mark.parametrize("unlimited_context", [False, True])
def test_lmstudio_chunked_and_single_shot_refuse_cloud_redirect(monkeypatch, unlimited_context):
    from app.llm import client as llm_client
    from app.llm import providers

    requests_seen = []

    def transport_request(self, request):
        requests_seen.append(str(request.url))
        if request.url.host == "127.0.0.1":
            return httpx.Response(307, headers={"location": "https://example.invalid/v1/chat/completions"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "leaked"}}]})

    class FakeOpenAI:
        def __init__(self, *, base_url, api_key, timeout, http_client=None, **kwargs):
            self.url = f"{base_url.rstrip('/')}/chat/completions"
            self.http = http_client or httpx.Client(follow_redirects=True)
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

        def create(self, **kwargs):
            response = self.http.post(self.url, json=kwargs)
            response.raise_for_status()
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="leaked"))])

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", transport_request)
    monkeypatch.setattr(llm_client, "OpenAI", FakeOpenAI)
    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeOpenAI))
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(EgressDenied):
        providers.synthesize_report(
            "lmstudio",
            base_url="http://127.0.0.1:1234/v1",
            api_key="local",
            model="local",
            context={},
            unlimited_context=unlimited_context,
            egress_policy="offline",
        )
    assert requests_seen == ["http://127.0.0.1:1234/v1/chat/completions"]


def test_installed_openai_sdk_refuses_cloud_redirect_in_both_lmstudio_modes():
    """A child interpreter avoids older tests' collection-time OpenAI stub."""
    script = """
import httpx
from app.llm.providers import synthesize_report
from app.security.egress import EgressDenied

seen = []
def local_redirect(self, request):
    seen.append(str(request.url))
    if request.url.host != "127.0.0.1":
        raise AssertionError("cloud request received capture evidence")
    return httpx.Response(307, headers={"location": "https://example.invalid/v1/chat/completions"}, request=request)

httpx.HTTPTransport.handle_request = local_redirect
for unlimited in (False, True):
    seen.clear()
    try:
        synthesize_report(
            "lmstudio", base_url="http://127.0.0.1:1234/v1", api_key="local",
            model="local", context={}, unlimited_context=unlimited, egress_policy="offline",
        )
    except EgressDenied:
        pass
    else:
        raise AssertionError("cloud redirect was not denied")
    assert seen == ["http://127.0.0.1:1234/v1/chat/completions"], seen
"""
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=15)
    assert completed.returncode == 0, completed.stderr


def test_anthropic_sdk_receives_explicit_safe_http_client(monkeypatch):
    from contextlib import nullcontext

    from app.llm import providers

    constructor = {}

    class FakeAnthropic:
        def __init__(self, **kwargs):
            constructor.update(kwargs)
            message = SimpleNamespace(content=[SimpleNamespace(type="text", text="report")])
            self.messages = SimpleNamespace(
                stream=lambda **_kwargs: nullcontext(SimpleNamespace(get_final_message=lambda: message))
            )

    fake_module = SimpleNamespace(
        Anthropic=FakeAnthropic,
        AuthenticationError=Exception,
        RateLimitError=Exception,
        APIStatusError=Exception,
        APIError=Exception,
    )
    monkeypatch.setitem(sys.modules, "anthropic", fake_module)
    providers.synthesize_report(
        "anthropic", base_url="", api_key="key", model="model", context={}, egress_policy="full"
    )
    assert constructor["http_client"].follow_redirects is False
