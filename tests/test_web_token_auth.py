"""Optional launch-token exchange for the local workbench."""

from __future__ import annotations

import itertools
import re

from fastapi.testclient import TestClient

from app.database.repository import CaseRepository
from app.utils.config_manager import ConfigManager
from app.web import app as web_app


def _app(tmp_path, monkeypatch):
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<html>Workbench</html>")
    monkeypatch.setattr(web_app, "STATIC_DIR", static)
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
    manager = ConfigManager(tmp_path / "settings.json")
    monkeypatch.setattr(web_app, "get_config_manager", lambda: manager)
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)
    return web_app.create_app()


def _client(tmp_path, monkeypatch) -> TestClient:
    return TestClient(_app(tmp_path, monkeypatch), base_url="http://localhost")


def _recording_client(tmp_path, monkeypatch) -> tuple[TestClient, dict]:
    """A client whose ``seen["query_string"]`` is what uvicorn's access log reads."""
    app = _app(tmp_path, monkeypatch)
    seen: dict = {}

    async def recording(scope, receive, send):
        await app(scope, receive, send)
        if scope["type"] == "http":
            seen["query_string"] = scope["query_string"]

    return TestClient(recording, base_url="http://localhost", follow_redirects=False), seen


def test_ui_token_mode_off_keeps_existing_api_access(tmp_path, monkeypatch):
    monkeypatch.delenv("PCAP_HUNTER_UI_TOKEN", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)
    client = _client(tmp_path, monkeypatch)

    assert client.get("/").status_code == 200
    assert client.get("/api/ui/bootstrap").status_code == 200


def test_ui_token_exchange_sets_strict_session_cookie_and_gates_every_api_route(tmp_path, monkeypatch, caplog):
    launch_token = "test-launch-token-secret"
    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", launch_token)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)
    client = _client(tmp_path, monkeypatch)

    assert client.get("/api/ui/bootstrap").status_code == 401
    assert client.get("/api/ui/settings").status_code == 401
    assert client.post("/api/ui/cases", json={"title": "no cookie"}).status_code == 401
    wrong = client.get("/", params={"token": "wrong"}, follow_redirects=False)
    assert wrong.status_code == 403
    assert "set-cookie" not in wrong.headers

    exchange = client.get("/", params={"token": launch_token}, follow_redirects=False)
    assert exchange.status_code == 303
    assert exchange.headers["location"] == "/"
    cookie = exchange.headers["set-cookie"]
    assert "pcap_hunter_ui_session=" in cookie
    assert "httponly" in cookie.lower()
    assert "samesite=strict" in cookie.lower()
    assert "path=/" in cookie.lower()
    assert exchange.headers["referrer-policy"] == "no-referrer"
    assert exchange.headers["cache-control"] == "no-store"
    assert launch_token not in str(exchange.headers) + exchange.text + caplog.text

    assert client.get("/api/ui/bootstrap").status_code == 200
    assert client.get("/api/ui/settings").status_code == 200
    assert client.get("/api/ui/bootstrap", headers={"Cookie": "pcap_hunter_ui_session=wrong"}).status_code == 401
    assert client.get("/api/ui/bootstrap", headers={"Origin": "https://attacker.example"}).status_code == 403


def test_generated_ui_token_is_logged_once_at_startup_and_exchanges(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("PCAP_HUNTER_UI_TOKEN", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_UI_AUTH", "token")
    client = _client(tmp_path, monkeypatch)

    with client:
        match = re.search(r"http://localhost:8501/\?token=([A-Za-z0-9_-]+)", caplog.text)
        assert match is not None
        launch_token = match.group(1)
        assert caplog.text.count(launch_token) == 1
        assert client.get("/api/ui/bootstrap").status_code == 401
        exchange = client.get("/", params={"token": launch_token}, follow_redirects=False)
        assert exchange.status_code == 303
        assert launch_token not in str(exchange.headers) + exchange.text
        assert client.get("/api/ui/bootstrap").status_code == 200
        assert caplog.text.count(launch_token) == 1


def test_lowercase_token_still_signs_in_and_stays_out_of_the_access_log(tmp_path, monkeypatch, caplog):
    launch_token = "test-launch-token-secret"
    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", launch_token)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)
    client, seen = _recording_client(tmp_path, monkeypatch)

    exchange = client.get(f"/?token={launch_token}")

    assert exchange.status_code == 303
    assert exchange.headers["location"] == "/"
    assert "pcap_hunter_ui_session=" in exchange.headers["set-cookie"]
    assert seen["query_string"] == b""
    assert launch_token not in str(exchange.headers) + exchange.text + caplog.text
    assert client.get("/api/ui/bootstrap").status_code == 200


def test_a_differently_capitalised_token_never_signs_in_or_reaches_the_access_log(tmp_path, monkeypatch, caplog):
    launch_token = "test-launch-token-secret"
    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", launch_token)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)
    client, seen = _recording_client(tmp_path, monkeypatch)
    capitalisations = ["".join(chars) for chars in itertools.product(*((c, c.upper()) for c in "token"))]
    # Only the exact lowercase name is the credential the login accepts.
    others = [name for name in capitalisations if name != "token"]
    assert len(others) == 31
    fields = [
        spelled
        for name in others
        for spelled in (
            name,
            "".join(f"%{ord(c):02X}" if c.isupper() else c for c in name),
            "".join(f"%{ord(c):02x}" for c in name),
        )
    ]

    for field in fields:
        for path in ("/", "/cases", "/api/ui/bootstrap"):
            seen.clear()

            response = client.get(f"{path}?{field}={launch_token}&privacy=1")

            assert response.status_code == (401 if path.startswith("/api/") else 200), (path, field)
            assert "set-cookie" not in response.headers, (path, field)
            assert seen["query_string"] == b"", (path, field)
            assert launch_token not in str(response.headers) + response.text, (path, field)
        assert client.get("/api/ui/bootstrap").status_code == 401, field
    assert launch_token not in caplog.text
