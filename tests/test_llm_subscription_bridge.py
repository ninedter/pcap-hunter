"""Tests for the host-side subscription bridge (stdlib HTTP server)."""

from __future__ import annotations

import ast
import json
import os
import socket
import stat
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from app.llm import subscription_bridge, subscription_cli
from app.llm.subscription_cli import BRIDGE_MAX_BODY_BYTES, SubscriptionCliError

TOKEN = "t0k"


@pytest.fixture
def server():
    srv = subscription_bridge.make_server("127.0.0.1", 0, TOKEN)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def _call(base, path, *, method="GET", body=None, headers=None, token=TOKEN):
    hdrs = dict(headers or {})
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


_STATUS = {"cli": "claude", "installed": True, "version": "1", "logged_in": True, "subscription": "max", "detail": ""}


def test_requires_bearer_token(server):
    with patch.object(subscription_cli, "cli_status", return_value=_STATUS):
        assert _call(server, "/v1/status?cli=claude", token=None)[0] == 401
        status, body = _call(server, "/v1/status?cli=claude", token="wrong")
        assert status == 401 and body["error"] == "bridge_unauthorized"
        status, body = _call(server, "/v1/status?cli=claude")
        assert status == 200 and body == _STATUS


def test_rejects_browser_origin(server):
    with patch.object(subscription_cli, "run_subscription_cli") as run:
        status, body = _call(
            server,
            "/v1/generate",
            method="POST",
            body={"cli": "claude", "model": "", "system_prompt": "s", "prompt": "p"},
            headers={"Origin": "http://evil.example"},
        )
    assert status == 403 and body["error"] == "origin_forbidden"
    run.assert_not_called()


@pytest.mark.parametrize("path", ["/v1/generate", "/v2/generate"])
def test_generate_returns_text(server, path):
    payload = {"cli": "codex", "model": "gpt-5", "system_prompt": "sys", "prompt": "hello"}
    with patch.object(subscription_cli, "run_subscription_cli", return_value="## Executive Summary") as run:
        status, body = _call(server, path, method="POST", body=payload)
    assert status == 200 and body == {"text": "## Executive Summary"}
    args, kwargs = run.call_args
    assert args == ("codex",)
    assert kwargs["model"] == "gpt-5" and kwargs["system_prompt"] == "sys" and kwargs["prompt"] == "hello"


@pytest.mark.parametrize("queued_seconds", [3, 10])
def test_generate_charges_queue_wait_to_job_budget(server, queued_seconds):
    payload = {"cli": "codex", "model": "", "system_prompt": "sys", "prompt": "hello", "timeout_seconds": 10}
    clock = SimpleNamespace(now=100.0)

    def acquire(*, timeout):
        assert timeout == 10
        clock.now += queued_seconds
        return True

    lock = MagicMock()
    lock.acquire.side_effect = acquire
    released = threading.Event()
    lock.release.side_effect = released.set
    with (
        patch.object(subscription_bridge, "time", SimpleNamespace(monotonic=lambda: clock.now)),
        patch.object(subscription_bridge, "_GENERATE_LOCK", lock),
        patch.object(subscription_cli, "run_subscription_cli", return_value="report") as run,
    ):
        status, body = _call(server, "/v1/generate", method="POST", body=payload)
        assert released.wait(10), "the server must release the test lock before the mock is removed"

    lock.release.assert_called_once()
    if queued_seconds == 10:
        assert status == 503 and body["error"] == "timeout"
        run.assert_not_called()
    else:
        assert status == 200 and body == {"text": "report"}
        assert run.call_args.kwargs["timeout"] == 7


def test_generate_maps_cli_errors(server):
    err = SubscriptionCliError("not_logged_in", "Run claude")
    with patch.object(subscription_cli, "run_subscription_cli", side_effect=err):
        status, body = _call(
            server,
            "/v1/generate",
            method="POST",
            body={"cli": "claude", "model": "", "system_prompt": "", "prompt": "p"},
        )
    assert status == 502 and body == {"error": "not_logged_in", "message": "Run claude"}


def test_bridge_serializes_the_installed_codex_version(server):
    err = SubscriptionCliError("codex_tool_lockdown", "Codex unavailable.", cli_version="codex-cli 0.175.0")
    with patch.object(subscription_cli, "run_subscription_cli", side_effect=err):
        status, body = _call(
            server,
            "/v2/generate",
            method="POST",
            body={
                "cli": "codex",
                "model": "",
                "system_prompt": "",
                "prompt": "p",
            },
        )
    assert status == 502 and body["cli_version"] == "codex-cli 0.175.0"


def test_every_response_carries_the_identity_header(server):
    def headers_of(path, *, token=TOKEN, method="GET", body=None, extra=None):
        hdrs = dict(extra or {})
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(server + path, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers

    with patch.object(subscription_cli, "cli_status", return_value=_STATUS):
        cases = [
            (200, headers_of("/v1/status?cli=claude")),
            (401, headers_of("/v1/status?cli=claude", token="wrong")),
            (403, headers_of("/v1/status?cli=claude", extra={"Origin": "http://evil.example"})),
            (404, headers_of("/v1/nope")),
        ]
    for expected, (status, headers) in cases:
        assert status == expected
        assert headers.get("X-PCAP-Hunter-Bridge") == "1"


def test_main_returns_1_when_port_is_taken(tmp_path, capsys):
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen()
        port = blocker.getsockname()[1]
        rc = subscription_bridge.main(["--port", str(port), "--token-file", str(tmp_path / "tok")])
    err = capsys.readouterr().err
    assert rc == 1
    assert err.startswith(f"Could not listen on 127.0.0.1:{port} (")
    assert 'ARGS="--port <free port>"' in err and "PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL" in err
    assert "Traceback" not in err and err.count("\n") == 1


def test_default_port_is_28765():
    assert subscription_cli.BRIDGE_PORT_DEFAULT == 28765


def test_generate_busy_queue_times_out_with_503(server):
    body = {"cli": "claude", "model": "", "system_prompt": "", "prompt": "p"}
    assert subscription_bridge._GENERATE_LOCK.acquire(blocking=False)
    try:
        with (
            patch.object(subscription_cli, "BRIDGE_QUEUE_TIMEOUT_SECONDS", 0.05),
            patch.object(subscription_cli, "run_subscription_cli") as run,
        ):
            status, resp = _call(server, "/v1/generate", method="POST", body=body)
    finally:
        subscription_bridge._GENERATE_LOCK.release()
    assert status == 503
    assert resp == {
        "error": "timeout",
        "message": "The subscription helper is busy with another report. Try again when it finishes.",
    }
    run.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        {"cli": "gemini", "model": "", "system_prompt": "", "prompt": "p"},
        {"cli": "claude", "model": "--yolo", "system_prompt": "", "prompt": "p"},
        {"cli": "claude", "model": "", "system_prompt": 5, "prompt": "p"},
        [1, 2],
        b"not json",
    ],
)
def test_generate_rejects_bad_requests(server, body):
    with patch.object(subscription_cli, "run_subscription_cli") as run:
        status, resp = _call(server, "/v1/generate", method="POST", body=body)
    assert status == 400 and resp["error"] == "invalid_request"
    run.assert_not_called()


def test_generate_rejects_oversized_body(server):
    with patch.object(subscription_cli, "run_subscription_cli") as run:
        status, resp = _call(
            server,
            "/v1/generate",
            method="POST",
            body=b"{}",
            headers={"Content-Length": str(BRIDGE_MAX_BODY_BYTES + 1)},
        )
    assert status == 413 and resp["error"] == "invalid_request"
    run.assert_not_called()


def test_unknown_path_is_404(server):
    assert _call(server, "/nope")[0] == 404


def test_status_unknown_cli_is_400(server):
    assert _call(server, "/v1/status?cli=gemini")[0] == 400


def test_ensure_token_creates_private_file(tmp_path: Path):
    path = tmp_path / "sub" / ".token"
    token = subscription_bridge.ensure_token(path)
    assert len(token) >= 40
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert subscription_bridge.ensure_token(path) == token


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory fsync")
def test_bridge_token_syncs_file_then_published_directory(tmp_path, monkeypatch):
    path = tmp_path / "token"
    synced = []
    fsync = os.fsync

    def observe(fd):
        synced.append((stat.S_ISDIR(os.fstat(fd).st_mode), path.exists()))
        fsync(fd)

    monkeypatch.setattr(os, "fsync", observe)
    assert subscription_bridge.ensure_token(path) == path.read_text().strip()
    assert synced == [(False, False), (True, True)]


def test_bridge_imports_stdlib_only():
    tree = ast.parse(Path(subscription_bridge.__file__).read_text())
    allowed = set(sys.stdlib_module_names) | {"__future__"}
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module]
        for name in names:
            assert name.split(".")[0] in allowed or name == "app.llm.subscription_cli" or name == "app.llm", name


def test_unexpected_status_failure_returns_json_500(server):
    with patch.object(subscription_cli, "cli_status", side_effect=RuntimeError("boom")):
        status, body = _call(server, "/v1/status?cli=claude")
    assert status == 500 and body["error"] == "failed"


def test_unicode_digit_content_length_is_413(server):
    with patch.object(subscription_cli, "run_subscription_cli") as run:
        status, body = _call(server, "/v1/generate", method="POST", body=b"{}", headers={"Content-Length": "²"})
    assert status == 413 and body["error"] == "invalid_request"
    run.assert_not_called()


def test_deeply_nested_json_is_400(server):
    with patch.object(subscription_cli, "run_subscription_cli") as run:
        status, body = _call(server, "/v1/generate", method="POST", body=b"[" * 200_000)
    assert status == 400 and body["error"] == "invalid_request"
    run.assert_not_called()


@pytest.mark.parametrize("empty_file", [True, False])
def test_concurrent_bridge_initializers_share_published_token(tmp_path, monkeypatch, empty_file):
    from concurrent.futures import ThreadPoolExecutor

    path = tmp_path / "token"
    if empty_file:
        path.touch()
    first = threading.Event()
    second = threading.Event()
    generate = subscription_bridge.secrets.token_urlsafe

    def slow_generation(size):
        if first.is_set():
            second.set()
        first.set()
        second.wait(timeout=1)
        return generate(size)

    monkeypatch.setattr(subscription_bridge.secrets, "token_urlsafe", slow_generation)
    with ThreadPoolExecutor(2) as pool:
        a = pool.submit(subscription_bridge.ensure_token, path)
        assert first.wait(timeout=5)
        b = pool.submit(subscription_bridge.ensure_token, path)
        assert a.result() == b.result() == path.read_text().strip()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
