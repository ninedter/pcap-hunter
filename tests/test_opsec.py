"""Tests for OPSEC hardening utilities."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from app.security.opsec import _check_scheme_downgrade, hardened_session, redact


class TestRedact:
    def test_short_string(self):
        assert redact("ab") == "***"

    def test_normal_string(self):
        assert redact("secret_key_12345") == "sec…"

    def test_empty_string(self):
        assert redact("") == ""

    def test_custom_keep(self):
        assert redact("abcdef", keep=4) == "abcd…"

    def test_exact_keep_length(self):
        assert redact("abc", keep=3) == "***"


class TestCheckSchemeDowngrade:
    def test_blocks_https_to_http(self):
        response = MagicMock()
        response.is_redirect = True
        response.url = "https://example.com/api"
        response.headers = {"Location": "http://example.com/api"}

        try:
            _check_scheme_downgrade(response)
            raise AssertionError("Should have raised ValueError")
        except ValueError as e:
            assert "downgrade" in str(e).lower()

    def test_allows_https_to_https(self):
        response = MagicMock()
        response.is_redirect = True
        response.url = "https://example.com/api"
        response.headers = {"Location": "https://example.com/other"}

        _check_scheme_downgrade(response)  # Should not raise

    def test_allows_non_redirect(self):
        response = MagicMock()
        response.is_redirect = False

        _check_scheme_downgrade(response)  # Should not raise


class TestHardenedSession:
    def test_returns_session(self):
        session = hardened_session()
        assert session is not None
        assert session.verify is True

    def test_user_agent_set(self):
        session = hardened_session()
        assert "pcap-hunter" in session.headers.get("User-Agent", "")

    def test_max_redirects(self):
        session = hardened_session()
        assert session.max_redirects == 3

    def test_trust_env_disabled(self):
        session = hardened_session()
        assert session.trust_env is False

    def test_custom_timeout(self):
        session = hardened_session(timeout=30)
        assert session is not None


def test_review_provider_get_disables_redirects_and_caps_decoded_body(monkeypatch):
    import io

    import pytest
    import requests

    from app.security import opsec

    session = hardened_session()
    adapter = session.get_adapter("https://")

    def send(request, **kwargs):
        response = requests.Response()
        response.request = request
        response.url = request.url
        response.status_code = 200
        response.raw = io.BytesIO(b"ordinary text")
        return response

    monkeypatch.setattr(adapter, "send", send)
    monkeypatch.setattr(opsec, "MAX_HTTP_RESPONSE_BYTES", 8, raising=False)
    with pytest.raises(ValueError, match="size limit"):
        session.get("https://registry.example/record")
    with patch.object(requests.Session, "send", return_value=requests.Response()) as dispatch:
        session.get("https://registry.example/record", headers={"Key": "fixture"})
    assert dispatch.call_args.kwargs["allow_redirects"] is False


def test_review_decoded_body_cap_applies_to_gzip(monkeypatch):
    import gzip
    import io

    import pytest
    import requests
    from urllib3.response import HTTPResponse

    from app.security import opsec

    session = hardened_session()
    body = b"sample inventory\n" * 20

    def send(request, **kwargs):
        response = requests.Response()
        response.request = request
        response.url = request.url
        response.status_code = 200
        response.raw = HTTPResponse(
            body=io.BytesIO(gzip.compress(body)), headers={"Content-Encoding": "gzip"}, preload_content=False
        )
        return response

    monkeypatch.setattr(session.get_adapter("https://"), "send", send)
    monkeypatch.setattr(opsec, "MAX_HTTP_RESPONSE_BYTES", 128)
    with pytest.raises(ValueError, match="size limit"):
        session.get("https://registry.example/record")


def test_review_redirect_is_returned_to_caller_without_reading_body(monkeypatch):
    import requests

    session = hardened_session()
    raw = MagicMock()
    response = requests.Response()
    response.status_code = 302
    response.headers["Location"] = "/moved"
    response.url = "https://registry.example/record"
    response.request = requests.Request("GET", response.url).prepare()
    response.raw = raw
    send = MagicMock(return_value=response)
    monkeypatch.setattr(session.get_adapter("https://"), "send", send)
    result = session.get(response.url)
    assert send.call_count == 1
    assert result.is_redirect and result.content == b""
    raw.stream.assert_not_called()
    raw.close.assert_called_once()


def test_hardened_session_accepts_large_shodan_banner():
    import io
    import json

    import requests

    session = hardened_session()
    banner = "x" * (3 * 1024 * 1024)
    body = json.dumps({"ip_str": "192.0.2.4", "data": [{"port": 443, "data": banner}]}).encode()
    url = "https://api.shodan.io/shodan/host/192.0.2.4"
    response = requests.Response()
    response.status_code = 200
    response.url = url
    response.raw = io.BytesIO(body)
    with patch.object(session.get_adapter(url), "send", return_value=response):
        assert session.get(url).json()["data"][0]["data"] == banner
