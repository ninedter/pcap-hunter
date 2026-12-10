"""The catch-all route that serves the built workbench and its client-side paths."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.web import app as web_app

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
