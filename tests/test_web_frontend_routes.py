"""The catch-all route that serves the built workbench and its client-side paths."""

from __future__ import annotations

import itertools

import pytest
from fastapi.testclient import TestClient

from app.database.repository import CaseRepository
from app.utils.config_manager import ConfigManager
from app.web import app as web_app
from tests.web_live_server import request_target, serving

# Requests go out as absolute URLs: httpx strips the leading slashes of a
# relative "//cases" when it joins it to the client's base URL.
BASE = "http://localhost"
SHELL = '<!doctype html><html><body><div id="root"></div></body></html>'


@pytest.fixture
def client(tmp_path, monkeypatch):
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text(SHELL)
    (static / "assets" / "index.js").write_text("console.log('ok')")
    (tmp_path / "secret.txt").write_text("outside the static directory")
    monkeypatch.setattr(web_app, "STATIC_DIR", static)
    monkeypatch.delenv("PCAP_HUNTER_UI_TOKEN", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)
    return TestClient(web_app.create_app(), base_url=BASE, follow_redirects=False)


@pytest.mark.parametrize(
    ("requested", "location"),
    [
        ("//cases", "/cases"),
        ("//reports/full-report", "/reports/full-report"),
        ("///settings/llm?privacy=1", "/settings/llm?privacy=1"),
        ("//reports/full-report?analysis_id=a1&view=x", "/reports/full-report?analysis_id=a1&view=x"),
        ("//", "/"),
        ("///", "/"),
    ],
)
def test_leading_doubled_slashes_redirect_to_the_collapsed_path(client, requested, location):
    response = client.get(BASE + requested)

    assert response.status_code == 307
    assert response.headers["location"] == location
    # The redirect passes through the workbench boundary like any other response.
    assert response.headers["content-security-policy"]


@pytest.mark.parametrize(
    "requested",
    [
        "//evil.example/x",
        "///evil.example/x",
        "//evil.example",
        "//\\evil.example/x",
        "//%5Cevil.example/x",
        "//%5C%5Cevil.example/x",
        "//%09/evil.example/x",
        "//%2F%2Fevil.example/x",
        "//https://evil.example/x",
        "//javascript:alert(1)",
    ],
)
def test_the_redirect_never_leaves_this_origin(client, requested):
    response = client.get(BASE + requested)

    assert response.status_code == 307
    location = response.headers["location"]
    # A single leading slash makes the target a path on this origin. A second
    # slash or a backslash (which browsers read as a slash) would make it a
    # protocol-relative URL that names another host.
    assert location.startswith("/")
    assert location[1:2] not in {"/", "\\"}
    assert "\t" not in location and "\n" not in location and "\r" not in location
    resolved = client.get(BASE + requested, follow_redirects=True)
    assert resolved.url.host == "localhost"


def test_evil_host_becomes_a_local_path(client):
    response = client.get(BASE + "//evil.example/x")

    assert response.headers["location"] == "/evil.example/x"


def test_following_the_redirect_loads_the_workbench_shell(client):
    response = client.get(BASE + "//cases", follow_redirects=True)

    assert response.status_code == 200
    assert response.url.path == "/cases"
    assert response.text == SHELL


def test_a_leading_doubled_slash_never_serves_a_file_outside_the_static_directory(client, tmp_path):
    secret = (tmp_path / "secret.txt").resolve()

    response = client.get(BASE + "/" + secret.as_posix(), follow_redirects=True)

    assert response.status_code == 200
    assert "outside the static directory" not in response.text
    assert response.text == SHELL


@pytest.mark.parametrize("path", ["/", "/cases", "/settings/llm", "/reports/full-report"])
def test_client_routes_still_serve_the_shell(client, path):
    response = client.get(BASE + path)

    assert response.status_code == 200
    assert response.text == SHELL


def test_assets_are_still_served(client):
    response = client.get(BASE + "/assets/index.js")

    assert response.status_code == 200
    assert response.text == "console.log('ok')"


@pytest.mark.parametrize(
    "path",
    [
        "/%2e%2e/secret.txt",
        "/assets/%2e%2e/%2e%2e/secret.txt",
        "/%2E%2E/%2E%2E/%2E%2E/etc/passwd",
    ],
)
def test_traversal_attempts_still_404(client, path):
    response = client.get(BASE + path)

    assert response.status_code == 404
    assert response.json() == {"detail": "not_found"}
    assert "outside the static directory" not in response.text


@pytest.mark.parametrize(
    ("requested", "location"),
    [
        # An encoded slash inside a segment is part of that segment: the client
        # router reads "settings%2Fllm" as one segment, not as Settings → LLM.
        ("//settings%2Fllm?privacy=1", "/settings%2Fllm?privacy=1"),
        ("//settings%2fllm", "/settings%2fllm"),
        ("//cases/a%20b/c%3Fd", "/cases/a%20b/c%3Fd"),
        ("//reports/x%252Fy", "/reports/x%252Fy"),
        # Leading encoded slashes are leading separators: the route sees them as
        # "/" too, so they collapse with the rest instead of looping.
        ("/%2Fcases", "/cases"),
        ("//%2f%2Fcases%2Fx", "/cases%2Fx"),
        ("//%2F%2Fevil.example/x", "/evil.example/x"),
    ],
)
def test_only_the_leading_separators_change_and_the_rest_of_the_path_is_kept_as_sent(client, requested, location):
    response = client.get(BASE + requested)

    assert response.status_code == 307
    assert response.headers["location"] == location


def test_a_server_without_raw_path_still_redirects_to_a_local_path(client):
    # ASGI makes raw_path optional. Without it the redirect falls back to the
    # decoded path, re-encoded, which keeps the single-slash guarantee.
    app = client.app

    async def without_raw_path(scope, receive, send):
        scope.pop("raw_path", None)
        await app(scope, receive, send)

    fallback = TestClient(without_raw_path, base_url=BASE, follow_redirects=False)

    assert fallback.get(BASE + "///settings/llm?privacy=1").headers["location"] == "/settings/llm?privacy=1"
    assert fallback.get(BASE + "//%5Cevil.example/x").headers["location"] == "/%5Cevil.example/x"


def test_a_leading_encoded_slash_does_not_loop(client):
    response = client.get(BASE + "/%2F%2Fcases", follow_redirects=True)

    assert response.status_code == 200
    assert response.url.path == "/cases"
    assert response.text == SHELL


# Token mode: the middleware removes the launch-token credential from the query
# before any handler or access log sees it. The redirect must still carry the
# other parameters, privacy view above all, and must never echo the token.
LAUNCH_TOKEN = "test-launch-token-secret"
SYNTHETIC_TOKEN = "synthetic-link-token-value"


@pytest.fixture
def token_app(tmp_path, monkeypatch):
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text(SHELL)
    monkeypatch.setattr(web_app, "STATIC_DIR", static)
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
    manager = ConfigManager(tmp_path / "settings.json")
    monkeypatch.setattr(web_app, "get_config_manager", lambda: manager)
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)
    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", LAUNCH_TOKEN)
    monkeypatch.delenv("PCAP_HUNTER_UI_AUTH", raising=False)
    return web_app.create_app()


@pytest.fixture
def token_client(token_app):
    return TestClient(token_app, base_url=BASE, follow_redirects=False)


@pytest.mark.parametrize(
    ("requested", "location"),
    [
        (f"//cases?privacy=1&token={SYNTHETIC_TOKEN}", "/cases?privacy=1"),
        (f"//cases?token={SYNTHETIC_TOKEN}&privacy=1", "/cases?privacy=1"),
        (
            f"///reports/full-report?analysis_id=a1&token={SYNTHETIC_TOKEN}&tag=x&tag=y&q=a%20b%26c+d&privacy=1",
            "/reports/full-report?analysis_id=a1&tag=x&tag=y&q=a%20b%26c+d&privacy=1",
        ),
        (f"//cases?privacy=1&token={SYNTHETIC_TOKEN}&token={LAUNCH_TOKEN}", "/cases?privacy=1"),
        # Starlette decodes the parameter name, so an encoded "token" is the
        # credential too and is removed the same way.
        (f"//cases?tok%65n={SYNTHETIC_TOKEN}&privacy=1", "/cases?privacy=1"),
        (f"//cases?token={SYNTHETIC_TOKEN}", "/cases"),
        (f"//?token={LAUNCH_TOKEN}", "/"),
        (f"//settings%2Fllm?token={SYNTHETIC_TOKEN}&privacy=1", "/settings%2Fllm?privacy=1"),
    ],
)
def test_token_mode_redirect_keeps_every_parameter_but_the_token(token_client, caplog, requested, location):
    response = token_client.get(BASE + requested)

    assert response.status_code == 307
    assert response.headers["location"] == location
    sent = str(response.headers) + response.text + caplog.text
    assert SYNTHETIC_TOKEN not in sent
    assert LAUNCH_TOKEN not in sent
    assert "set-cookie" not in response.headers


def test_token_mode_redirect_keeps_privacy_without_a_token_in_the_query(token_client):
    response = token_client.get(BASE + "//cases?privacy=1&analysis_id=a1")

    assert response.status_code == 307
    assert response.headers["location"] == "/cases?privacy=1&analysis_id=a1"


def _recording_client(app) -> tuple[TestClient, dict]:
    """A client whose ``seen["query_string"]`` is the server-owned scope's query.

    Uvicorn's access logger reads that scope's query when the response starts,
    after the middleware has had its say. The live tests further down read
    Uvicorn's real log line as well.
    """
    seen: dict = {}

    async def recording(scope, receive, send):
        await app(scope, receive, send)
        if scope["type"] == "http":
            seen["query_string"] = scope["query_string"]

    return TestClient(recording, base_url=BASE, follow_redirects=False), seen


def test_token_mode_still_hides_the_token_from_the_access_log(token_app):
    # The redirect must not undo the middleware's removal.
    client, seen = _recording_client(token_app)
    response = client.get(BASE + f"//cases?privacy=1&token={SYNTHETIC_TOKEN}")

    # The handler built the Location from the token-free query; the scope the
    # access log reads holds no query at all.
    assert response.headers["location"] == "/cases?privacy=1"
    assert seen["query_string"] == b""


# Every ASCII capitalisation of the parameter name, "token" first.
TOKEN_CAPITALISATIONS = ["".join(chars) for chars in itertools.product(*((c, c.upper()) for c in "token"))]
NAME_SPELLINGS = {
    "as-typed": lambda name: name,
    "capitals-encoded": lambda name: "".join(f"%{ord(c):02X}" if c.isupper() else c for c in name),
    "every-byte-encoded": lambda name: "".join(f"%{ord(c):02x}" for c in name),
}


@pytest.mark.parametrize("spell", NAME_SPELLINGS.values(), ids=NAME_SPELLINGS.keys())
@pytest.mark.parametrize("beside_lowercase", [False, True], ids=["alone", "beside-lowercase"])
def test_token_mode_redirect_drops_the_token_in_every_capitalisation(token_app, caplog, spell, beside_lowercase):
    client, seen = _recording_client(token_app)
    assert len(TOKEN_CAPITALISATIONS) == 32

    for name in TOKEN_CAPITALISATIONS:
        field = f"{spell(name)}={SYNTHETIC_TOKEN}"
        query = f"privacy=1&{field}&q=Token&tokens=2"
        if beside_lowercase:
            query = f"token={LAUNCH_TOKEN}&{query}"
        seen.clear()

        response = client.get(BASE + "//cases?" + query)

        # privacy, a value that reads "Token" and a longer name all survive.
        assert response.status_code == 307, field
        assert response.headers["location"] == "/cases?privacy=1&q=Token&tokens=2", field
        # A token-bearing request is logged without any query at all.
        assert seen["query_string"] == b"", field
        sent = str(response.headers) + response.text
        assert SYNTHETIC_TOKEN not in sent, field
        assert LAUNCH_TOKEN not in sent, field
        assert "set-cookie" not in response.headers, field
    assert SYNTHETIC_TOKEN not in caplog.text
    assert LAUNCH_TOKEN not in caplog.text


def test_signed_in_analyst_lands_on_cases_with_privacy_view_still_authenticated(token_client):
    exchange = token_client.get("/", params={"token": LAUNCH_TOKEN})
    assert exchange.status_code == 303
    assert token_client.get("/api/ui/bootstrap").status_code == 200

    response = token_client.get(BASE + f"//cases?privacy=1&token={SYNTHETIC_TOKEN}", follow_redirects=True)

    assert response.status_code == 200
    assert response.text == SHELL
    assert response.url.path == "/cases"
    assert response.url.query == b"privacy=1"
    assert [hop.status_code for hop in response.history] == [307]
    # The session cookie survives the hop, so the shell's API calls still work.
    assert token_client.get("/api/ui/bootstrap").status_code == 200


def test_signed_out_visitor_gets_what_other_routes_give_them(token_client):
    response = token_client.get(BASE + f"//cases?privacy=1&token={SYNTHETIC_TOKEN}", follow_redirects=True)
    direct = token_client.get(BASE + f"/cases?privacy=1&token={SYNTHETIC_TOKEN}")

    assert response.url.path == "/cases"
    assert response.url.query == b"privacy=1"
    # A client route serves the shell without a session; the shell's API calls
    # are what require one. The redirect neither signs the visitor in nor out.
    assert (response.status_code, response.text) == (direct.status_code, direct.text) == (200, SHELL)
    assert "set-cookie" not in response.headers and "set-cookie" not in direct.headers
    assert token_client.get("/api/ui/bootstrap").status_code == 401


# A second credential an integration might put beside the launch token. The
# redirect carries it on like any other parameter; the access log must not.
SECOND_CREDENTIAL = "fixture-api-key-placeholder"


def _live(client, target: str) -> str:
    """An absolute URL on the live server; httpx would collapse a relative ``//``."""
    return str(client.base_url).rstrip("/") + target


@pytest.mark.parametrize("spell", NAME_SPELLINGS.values(), ids=NAME_SPELLINGS.keys())
@pytest.mark.parametrize("beside_lowercase", [False, True], ids=["alone", "beside-lowercase"])
def test_uvicorn_logs_no_query_for_a_token_bearing_redirect_in_any_spelling(token_app, caplog, spell, beside_lowercase):
    # Two observations of each request, asserted apart: the Location the
    # handler built from its query, and the line Uvicorn itself logged.
    rest = f"privacy=1&api_key={SECOND_CREDENTIAL}&q=Token&tokens=2"
    locations = []
    with serving(token_app) as (client, access_log):
        for name in TOKEN_CAPITALISATIONS:
            query = f"privacy=1&{spell(name)}={SYNTHETIC_TOKEN}&api_key={SECOND_CREDENTIAL}&q=Token&tokens=2"
            if beside_lowercase:
                query = f"token={LAUNCH_TOKEN}&{query}"
            response = client.get(_live(client, "//cases?" + query))
            assert response.status_code == 307, name
            assert "set-cookie" not in response.headers, name
            locations.append(response.headers["location"])

    # The handler: every non-token parameter, as sent, and no token variant.
    assert locations == [f"/cases?{rest}"] * 32
    # Uvicorn's access log: the path alone.
    assert [request_target(line) for line in access_log] == ["//cases"] * 32
    logged = "\n".join(access_log) + caplog.text
    assert SECOND_CREDENTIAL not in logged
    assert SYNTHETIC_TOKEN not in logged
    assert LAUNCH_TOKEN not in logged


def test_uvicorn_logs_a_redirect_without_a_token_field_as_sent(token_app):
    with serving(token_app) as (client, access_log):
        response = client.get(_live(client, "//cases?privacy=1&analysis_id=a1&tokens=2"))

    assert response.status_code == 307
    assert response.headers["location"] == "/cases?privacy=1&analysis_id=a1&tokens=2"
    assert [request_target(line) for line in access_log] == ["//cases?privacy=1&analysis_id=a1&tokens=2"]
