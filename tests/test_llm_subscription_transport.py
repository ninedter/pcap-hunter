"""Tests for the subscription transport (app/llm/subscription.py): local CLI vs host bridge."""

from __future__ import annotations

import json
from unittest.mock import patch

import httpx
import pytest

from app.llm import subscription
from app.llm import subscription_cli as cli_mod
from app.llm.subscription_cli import SubscriptionCliError

BRIDGE = "http://host.docker.internal:28765"
DOWN_MESSAGE = (
    "The subscription helper is not running. On the host, run: make subscription-bridge "
    '(on Linux Docker, add ARGS="--host 172.17.0.1").'
)
TOKEN_MESSAGE = (
    "pcap-hunter could not read the subscription helper's token. Set PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN, "
    "or point PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE at the helper's token file."
)
UNAUTHORIZED_MESSAGE = "The subscription helper rejected pcap-hunter's token. Restart the helper, then retry."


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (subscription.BRIDGE_URL_ENV, subscription.BRIDGE_TOKEN_ENV, subscription.BRIDGE_TOKEN_FILE_ENV):
        monkeypatch.delenv(name, raising=False)


def _bridge_env(monkeypatch, url=BRIDGE + "/", token="tok"):
    monkeypatch.setenv(subscription.BRIDGE_URL_ENV, url)
    monkeypatch.setenv(subscription.BRIDGE_TOKEN_ENV, token)


def _mock_client(handler, *, bridge_header=True):
    """Patch the module's httpx.Client so it uses a MockTransport, recording constructor kwargs."""
    real_client = httpx.Client
    seen: dict = {}

    def with_header(request):
        response = handler(request)
        if bridge_header:
            response.headers[cli_mod.BRIDGE_IDENTITY_HEADER] = "1"
        return response

    def factory(**kwargs):
        seen.update(kwargs)
        return real_client(
            transport=httpx.MockTransport(with_header), **{k: v for k, v in kwargs.items() if k != "transport"}
        )

    return patch.object(subscription.httpx, "Client", factory), seen


def test_local_mode_calls_cli_directly():
    with patch.object(cli_mod, "run_subscription_cli", return_value="## report") as run:
        out = subscription.generate("claude", system_prompt="sys", prompt="usr", model="opus")

    assert out == "## report"
    run.assert_called_once_with("claude", system_prompt="sys", prompt="usr", model="opus")


def test_bridge_mode_posts_contract(monkeypatch):
    _bridge_env(monkeypatch)
    requests: list[httpx.Request] = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"text": "## from bridge"})

    ctx, seen = _mock_client(handler)
    with ctx, patch.object(cli_mod, "run_subscription_cli") as local:
        out = subscription.generate("codex", system_prompt="sys", prompt="usr", model="gpt-5")

    assert out == "## from bridge"
    local.assert_not_called()
    (request,) = requests
    assert request.method == "POST"
    assert str(request.url) == BRIDGE + "/v2/generate"
    assert request.headers["Authorization"] == "Bearer tok"
    assert json.loads(request.content) == {"cli": "codex", "model": "gpt-5", "system_prompt": "sys", "prompt": "usr"}
    assert seen["trust_env"] is False and seen["follow_redirects"] is False
    assert seen["timeout"].connect == 5.0
    assert seen["timeout"].read == 1570.0
    assert seen["timeout"].read == (
        cli_mod.SUBSCRIPTION_TIMEOUT_SECONDS
        + 2 * cli_mod.STATUS_TIMEOUT_SECONDS
        + cli_mod.BRIDGE_QUEUE_TIMEOUT_SECONDS
        + 30
    )


def test_bridge_down_says_start_helper(monkeypatch):
    _bridge_env(monkeypatch)

    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    ctx, _ = _mock_client(handler)
    with ctx, pytest.raises(SubscriptionCliError) as info:
        subscription.generate("claude", system_prompt="s", prompt="p")

    assert info.value.kind == "bridge_unavailable"
    assert info.value.message == DOWN_MESSAGE
    assert "make subscription-bridge" in info.value.message


FOREIGN_MESSAGE = (
    "Something else is answering at the subscription helper address, not the pcap-hunter helper. "
    'Start the helper on a free port (make subscription-bridge ARGS="--port <free port>") '
    "and set PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL to match."
)


def test_response_without_identity_header_is_foreign_listener(monkeypatch):
    _bridge_env(monkeypatch)
    ctx, _ = _mock_client(lambda request: httpx.Response(200, json={"text": "x"}), bridge_header=False)
    with ctx, pytest.raises(SubscriptionCliError) as info:
        subscription.generate("claude", system_prompt="s", prompt="p")
    assert info.value.kind == "bridge_unavailable" and info.value.message == FOREIGN_MESSAGE
    with ctx:
        status = subscription.status("claude")
    assert status["detail"] == FOREIGN_MESSAGE and status["transport"] == "bridge"


def test_bridge_connect_timeout_is_unavailable(monkeypatch):
    _bridge_env(monkeypatch)

    def handler(request):
        raise httpx.ConnectTimeout("dropped", request=request)

    ctx, _ = _mock_client(handler)
    with ctx, pytest.raises(SubscriptionCliError) as info:
        subscription.generate("claude", system_prompt="s", prompt="p")

    assert info.value.kind == "bridge_unavailable"
    assert info.value.message == DOWN_MESSAGE


def test_bridge_503_busy_maps_to_timeout(monkeypatch):
    _bridge_env(monkeypatch)
    busy = "The subscription helper is busy with another report. Try again when it finishes."
    ctx, _ = _mock_client(lambda request: httpx.Response(503, json={"error": "timeout", "message": busy}))
    with ctx, pytest.raises(SubscriptionCliError) as info:
        subscription.generate("claude", system_prompt="s", prompt="p")

    assert info.value.kind == "timeout" and "time" in info.value.message.lower()


def test_blank_token_does_not_send_request(monkeypatch, tmp_path):
    monkeypatch.setenv(subscription.BRIDGE_URL_ENV, BRIDGE)
    monkeypatch.setenv(subscription.BRIDGE_TOKEN_FILE_ENV, str(tmp_path / "missing"))
    calls: list[httpx.Request] = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"text": "x"})

    ctx, _ = _mock_client(handler)
    with ctx, pytest.raises(SubscriptionCliError) as info:
        subscription.generate("claude", system_prompt="s", prompt="p")
    assert info.value.kind == "bridge_unauthorized" and info.value.message == TOKEN_MESSAGE
    with ctx:
        status = subscription.status("claude")
    assert status["detail"] == TOKEN_MESSAGE and status["transport"] == "bridge"
    assert calls == []


def test_bridge_401_is_unauthorized(monkeypatch):
    _bridge_env(monkeypatch)
    ctx, _ = _mock_client(lambda request: httpx.Response(401, json={"error": "unauthorized", "message": "nope"}))
    with ctx, pytest.raises(SubscriptionCliError) as info:
        subscription.generate("claude", system_prompt="s", prompt="p")

    assert info.value.kind == "bridge_unauthorized"
    assert info.value.message == UNAUTHORIZED_MESSAGE


@pytest.mark.parametrize(
    ("kind", "version", "needle"),
    [
        ("codex_tool_lockdown", "codex-cli 0.176.2", "codex-cli 0.176.2"),
        ("codex_tool_lockdown", "codex-cli 0.176.2 PRIVATE_CASE_TOKEN", "Codex"),
        ("tool_lockdown", None, "too old for tool lockdown"),
        ("rate_limited", None, "usage limit"),
    ],
)
def test_bridge_diagnostics_preserve_only_safe_metadata(monkeypatch, kind, version, needle):
    _bridge_env(monkeypatch)
    ctx, _ = _mock_client(
        lambda _: httpx.Response(
            502,
            json={
                "error": kind,
                "message": "PRIVATE_CASE_TOKEN",
                "cli_version": version,
            },
        )
    )
    with ctx, pytest.raises(SubscriptionCliError) as error:
        subscription.generate("codex" if kind == "codex_tool_lockdown" else "claude", system_prompt="s", prompt="p")
    assert error.value.kind == kind and needle in error.value.message
    assert "0.174.0" not in error.value.message and "PRIVATE_CASE_TOKEN" not in error.value.message


def test_bridge_error_kind_survives_but_message_is_private(monkeypatch):
    _bridge_env(monkeypatch)
    ctx, _ = _mock_client(lambda request: httpx.Response(502, json={"error": "not_logged_in", "message": "x"}))
    with ctx, pytest.raises(SubscriptionCliError) as info:
        subscription.generate("claude", system_prompt="s", prompt="p")

    assert info.value.kind == "not_logged_in" and info.value.message != "x"


def test_bridge_garbage_response_becomes_cli_error(monkeypatch):
    _bridge_env(monkeypatch)
    ctx, _ = _mock_client(lambda request: httpx.Response(200, text="<html>not json</html>"))
    with ctx, pytest.raises(SubscriptionCliError) as info:
        subscription.generate("claude", system_prompt="s", prompt="p")

    assert info.value.kind == "failed"


def test_status_bridge_mode_uses_get_with_bearer(monkeypatch):
    _bridge_env(monkeypatch)
    requests: list[httpx.Request] = []
    payload = {
        "cli": "claude",
        "installed": True,
        "version": "2.1.0",
        "logged_in": True,
        "subscription": True,
        "detail": "ok",
        "tools_disabled": True,
    }

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=payload)

    ctx, seen = _mock_client(handler)
    with ctx:
        status = subscription.status("claude")

    (request,) = requests
    assert request.method == "GET"
    assert request.url.path == "/v1/status" and request.url.params["cli"] == "claude"
    assert request.headers["Authorization"] == "Bearer tok"
    assert seen["timeout"].connect == 5.0
    assert seen["timeout"].read == cli_mod.STATUS_TIMEOUT_SECONDS + 10 == 30.0
    assert status == {**payload, "transport": "bridge"}


def test_old_helper_cannot_claim_readiness_or_run_a_report(monkeypatch):
    _bridge_env(monkeypatch)
    requested = []

    def old_helper(request):
        requested.append(request.url.path)
        if request.url.path == "/v1/status":
            return httpx.Response(
                200, json={"installed": True, "logged_in": True, "subscription": True, "detail": "ok"}
            )
        if request.url.path == "/v1/generate":
            pytest.fail("old generate endpoint can run a tool-enabled CLI")
        return httpx.Response(404, json={"error": "not_found", "message": "Unknown path."})

    ctx, _ = _mock_client(old_helper)
    with ctx:
        info = subscription.status("codex")
        assert not subscription.is_ready(info) and "restart" in info["detail"]
        with pytest.raises(SubscriptionCliError):
            subscription.generate("codex", system_prompt="s", prompt="p")
    assert requested == ["/v1/status", "/v2/generate"]


def test_status_never_raises_when_bridge_down(monkeypatch):
    _bridge_env(monkeypatch)

    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    ctx, _ = _mock_client(handler)
    with ctx:
        status = subscription.status("codex")

    assert status["installed"] is False and status["logged_in"] is False and status["subscription"] is False
    assert status["version"] is None
    assert status["transport"] == "bridge"
    assert status["detail"] == DOWN_MESSAGE


def test_status_401_reports_token_rejected(monkeypatch):
    _bridge_env(monkeypatch)
    ctx, _ = _mock_client(lambda request: httpx.Response(401, json={"error": "unauthorized", "message": "no"}))
    with ctx:
        status = subscription.status("claude")

    assert status["detail"] == UNAUTHORIZED_MESSAGE and status["installed"] is False


def test_status_local_mode_adds_transport():
    payload = {
        "cli": "claude",
        "installed": True,
        "version": "1",
        "logged_in": True,
        "subscription": False,
        "detail": "d",
    }
    with patch.object(cli_mod, "cli_status", return_value=dict(payload)):
        assert subscription.status("claude") == {**payload, "transport": "local"}


def test_status_local_mode_never_raises():
    with patch.object(cli_mod, "cli_status", side_effect=RuntimeError("boom")):
        status = subscription.status("claude")

    assert status["installed"] is False and status["transport"] == "local"


def test_token_from_file(monkeypatch, tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("file-token\n", encoding="utf-8")
    monkeypatch.setenv(subscription.BRIDGE_TOKEN_FILE_ENV, str(token_file))

    assert subscription.bridge_token() == "file-token"


def test_token_env_wins_over_file(monkeypatch, tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("file-token", encoding="utf-8")
    monkeypatch.setenv(subscription.BRIDGE_TOKEN_FILE_ENV, str(token_file))
    monkeypatch.setenv(subscription.BRIDGE_TOKEN_ENV, " env-token ")

    assert subscription.bridge_token() == "env-token"


def test_token_unreadable_file_is_blank(monkeypatch, tmp_path):
    monkeypatch.setenv(subscription.BRIDGE_TOKEN_FILE_ENV, str(tmp_path / "missing"))

    assert subscription.bridge_token() == ""


def test_bridge_url_strips_and_validates(monkeypatch):
    assert subscription.bridge_url() == ""
    monkeypatch.setenv(subscription.BRIDGE_URL_ENV, "  http://h:28765/  ")
    assert subscription.bridge_url() == "http://h:28765"
    monkeypatch.setenv(subscription.BRIDGE_URL_ENV, "file:///etc/passwd")
    assert subscription.bridge_url() == ""
