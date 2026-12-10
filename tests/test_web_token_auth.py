"""Optional launch-token exchange for the local workbench."""

from __future__ import annotations

import itertools
import re

import pytest
from fastapi.testclient import TestClient

from app.database.repository import CaseRepository
from app.utils.config_manager import ConfigManager
from app.web import app as web_app
from tests.web_live_server import request_target, serving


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
    """A client whose ``seen["query_string"]`` is the server-owned scope's query.

    That is the scope Uvicorn builds and its access logger reads; the live
    tests below read Uvicorn's real log line as well.
    """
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
            # A token-bearing request is logged without any query at all.
            assert seen["query_string"] == b"", (path, field)
            assert launch_token not in str(response.headers) + response.text, (path, field)
        assert client.get("/api/ui/bootstrap").status_code == 401, field
    assert launch_token not in caplog.text


# A pcap magic number and padding. The queue below never runs it.
FIXTURE_CAPTURE = bytes.fromhex("d4c3b2a1") + bytes(20)


class _RecordingQueue:
    """Stands in for the job queue: keeps what the upload would enqueue and runs nothing."""

    def __init__(self) -> None:
        self.submissions: list = []

    def enqueue_case(self, case, submissions):
        self.submissions.extend(submissions)
        return [f"job-{index}" for index in range(len(submissions))]


def _signed_in_upload_client(tmp_path, monkeypatch, launch_token) -> tuple[TestClient, dict, _RecordingQueue]:
    """A signed-in token-mode client whose saved policy is more permissive than offline.

    The saved settings choose the full egress policy and leave the LLM on, so an
    upload that lost its explicit offline policy or LLM opt-out would show it.
    """
    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", launch_token)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_EGRESS_POLICY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_LLM_ENABLED", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    client, seen = _recording_client(tmp_path, monkeypatch)
    web_app.get_config_manager().set("cfg_egress_policy", "full")
    queue = _RecordingQueue()
    monkeypatch.setattr(web_app, "get_queue", lambda: queue)
    assert client.get("/", params={"token": launch_token}).status_code == 303
    return client, seen, queue


def test_a_signed_in_upload_without_options_takes_the_saved_policy_and_llm(tmp_path, monkeypatch):
    # The control for the test below: without explicit options the fixture
    # really does resolve to the permissive saved values.
    client, _, queue = _signed_in_upload_client(tmp_path, monkeypatch, "test-launch-token-secret")

    response = client.post("/api/ui/uploads", files={"files": ("fixture.pcap", FIXTURE_CAPTURE)})

    assert response.status_code == 202
    [submission] = queue.submissions
    assert submission.options["egress_policy"] == "full"
    assert submission.options["llm_enabled"] is True


@pytest.mark.parametrize("field", ["Token", "token"], ids=["mixed-case", "lowercase"])
def test_a_signed_in_upload_keeps_its_offline_policy_and_llm_opt_out_beside_a_token_field(
    tmp_path, monkeypatch, caplog, field
):
    launch_token = "test-launch-token-secret"
    client, seen, queue = _signed_in_upload_client(tmp_path, monkeypatch, launch_token)

    response = client.post(
        f"/api/ui/uploads?{field}={launch_token}&egress_policy=offline&include_llm=false",
        files={"files": ("fixture.pcap", FIXTURE_CAPTURE)},
    )

    assert response.status_code == 202
    [submission] = queue.submissions
    assert submission.options["egress_policy"] == "offline"
    assert submission.options["llm_enabled"] is False
    assert submission.options["osint_enabled"] is False
    # The handler saw every other parameter; the server-owned scope the access
    # log reads holds no query at all.
    assert seen["query_string"] == b""
    assert launch_token not in str(response.headers) + response.text + caplog.text


# A second credential an integration might put beside the launch token. No
# route reads it; it must still never reach the access log.
SECOND_CREDENTIAL = "fixture-api-key-placeholder"


def test_uvicorn_logs_no_query_for_a_login_that_carries_a_second_credential(tmp_path, monkeypatch, caplog):
    launch_token = "test-launch-token-secret"
    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", launch_token)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)

    with serving(_app(tmp_path, monkeypatch)) as (client, access_log):
        exchange = client.get(f"/?token={launch_token}&api_key={SECOND_CREDENTIAL}")

        assert exchange.status_code == 303
        assert exchange.headers["location"] == "/"
        assert "pcap_hunter_ui_session=" in exchange.headers["set-cookie"]
        assert client.get("/api/ui/bootstrap").status_code == 200
        session = client.cookies["pcap_hunter_ui_session"]

    assert [request_target(line) for line in access_log] == ["/", "/api/ui/bootstrap"]
    logged = "\n".join(access_log) + caplog.text
    assert SECOND_CREDENTIAL not in logged
    assert launch_token not in logged
    assert session not in logged


@pytest.mark.parametrize("field", ["Token", "token", "%54oKEN"], ids=["mixed-case", "lowercase", "encoded"])
def test_uvicorn_logs_no_query_for_a_signed_in_upload_whose_handler_still_gets_its_options(
    tmp_path, monkeypatch, caplog, field
):
    # Two observations of one request, asserted apart: what the handler was
    # given, and what Uvicorn itself wrote to its access log.
    launch_token = "test-launch-token-secret"
    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", launch_token)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_EGRESS_POLICY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_LLM_ENABLED", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    app = _app(tmp_path, monkeypatch)
    web_app.get_config_manager().set("cfg_egress_policy", "full")
    queue = _RecordingQueue()
    monkeypatch.setattr(web_app, "get_queue", lambda: queue)

    with serving(app) as (client, access_log):
        assert client.get("/", params={"token": launch_token}).status_code == 303
        response = client.post(
            f"/api/ui/uploads?{field}={launch_token}&egress_policy=offline"
            f"&api_key={SECOND_CREDENTIAL}&include_llm=false",
            files={"files": ("fixture.pcap", FIXTURE_CAPTURE)},
        )

    # The handler: every non-token parameter arrived as sent.
    assert response.status_code == 202
    [submission] = queue.submissions
    assert submission.options["egress_policy"] == "offline"
    assert submission.options["llm_enabled"] is False
    assert submission.options["osint_enabled"] is False
    # Uvicorn's access log: the path alone, for the login and for the upload.
    assert [request_target(line) for line in access_log] == ["/", "/api/ui/uploads"]
    logged = "\n".join(access_log) + caplog.text
    assert SECOND_CREDENTIAL not in logged
    assert launch_token not in logged


def test_uvicorn_logs_a_query_without_a_token_field_as_sent(tmp_path, monkeypatch):
    # Token mode on, no token field: logged and handled as before this change.
    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", "test-launch-token-secret")
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)

    with serving(_app(tmp_path, monkeypatch)) as (client, access_log):
        assert client.get("/cases?privacy=1&tokens=2&q=Token").status_code == 200
        assert client.get("/api/ui/bootstrap?privacy=1").status_code == 401

    assert [request_target(line) for line in access_log] == [
        "/cases?privacy=1&tokens=2&q=Token",
        "/api/ui/bootstrap?privacy=1",
    ]


def test_uvicorn_logs_the_whole_query_when_token_mode_is_off(tmp_path, monkeypatch):
    # Without a launch token there is no credential in the URL to protect, and
    # the middleware leaves the query alone, as it always has.
    monkeypatch.delenv("PCAP_HUNTER_UI_TOKEN", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)

    with serving(_app(tmp_path, monkeypatch)) as (client, access_log):
        assert client.get("/cases?token=anything&privacy=1").status_code == 200

    assert [request_target(line) for line in access_log] == ["/cases?token=anything&privacy=1"]
