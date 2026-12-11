"""Integrations API OpenAPI snapshot and docs/API.md drift guards."""

from __future__ import annotations

import json
import re

import pytest

from scripts import export_api_openapi as exporter


def test_checked_in_api_openapi_snapshot_is_current():
    schema = exporter.build_openapi_schema()
    rendered = exporter.render_openapi_json(schema)

    assert exporter.OPENAPI_OUTPUT.is_file()
    assert exporter.OPENAPI_OUTPUT.read_bytes() == rendered

    parsed = json.loads(rendered.decode("utf-8"))
    assert parsed["info"]["title"] == "PCAP Hunter Integrations API"
    assert "/healthz" in parsed["paths"]
    assert "/api/v1/pcaps" in parsed["paths"]
    assert "/api/v1/iocs.json" in parsed["paths"]
    assert "/api/v1/admin/keys" in parsed["paths"]
    assert "/api/v1/agent/cases" in parsed["paths"]


def test_docs_api_md_generated_section_matches_openapi():
    schema = exporter.build_openapi_schema()
    rendered_md = exporter.render_markdown_reference(schema)
    current_doc = exporter.API_DOC.read_text(encoding="utf-8")

    assert exporter.BEGIN_MARKER in current_doc
    assert exporter.END_MARKER in current_doc
    assert exporter.update_api_doc(current_doc, rendered_md) == current_doc


def test_every_openapi_operation_appears_in_rendered_markdown():
    schema = exporter.build_openapi_schema()
    rendered_md = exporter.render_markdown_reference(schema)

    assert "Schema-Declared Statuses" in rendered_md
    assert "case-scoped agent (`pha_`)" in rendered_md
    assert "Schema-declared responses:" in rendered_md
    for path, methods in schema["paths"].items():
        for method in methods:
            if method.lower() in {"get", "post", "put", "patch", "delete"}:
                assert f"**`{method.upper()} {path}`**" in rendered_md


def test_cli_check_passes_when_current_and_fails_on_drift(monkeypatch, tmp_path, capsys):
    assert exporter.main(["--check"]) == 0

    openapi_copy = tmp_path / "openapi.json"
    doc_copy = tmp_path / "API.md"
    openapi_copy.write_bytes(exporter.OPENAPI_OUTPUT.read_bytes())
    doc_copy.write_text(exporter.API_DOC.read_text(encoding="utf-8"), encoding="utf-8")

    monkeypatch.setattr(exporter, "OPENAPI_OUTPUT", openapi_copy)
    monkeypatch.setattr(exporter, "API_DOC", doc_copy)

    assert exporter.main(["--check"]) == 0

    # Drift in docs/API.md alone must fail --check
    doc_copy.write_text(
        doc_copy.read_text(encoding="utf-8").replace("OpenAPI Route Index", "Stale Route Index"),
        encoding="utf-8",
    )
    assert exporter.main(["--check"]) == 1
    assert "API.md" in capsys.readouterr().err

    # Regenerate restores sync
    assert exporter.main([]) == 0
    assert exporter.main(["--check"]) == 0

    # Drift in openapi.json alone must fail --check
    openapi_copy.write_text("{}\n", encoding="utf-8")
    assert exporter.main(["--check"]) == 1
    assert "openapi.json" in capsys.readouterr().err


def test_cli_check_rendered_verifies_docs_without_importing_app(monkeypatch, tmp_path, capsys):
    openapi_copy = tmp_path / "openapi.json"
    doc_copy = tmp_path / "API.md"
    openapi_copy.write_bytes(exporter.OPENAPI_OUTPUT.read_bytes())
    doc_copy.write_text(exporter.API_DOC.read_text(encoding="utf-8"), encoding="utf-8")

    monkeypatch.setattr(exporter, "OPENAPI_OUTPUT", openapi_copy)
    monkeypatch.setattr(exporter, "API_DOC", doc_copy)
    monkeypatch.setattr(
        exporter, "build_openapi_schema", lambda: (_ for _ in ()).throw(AssertionError("should not run"))
    )

    assert exporter.main(["--check-rendered"]) == 0

    # Non-canonical JSON formatting must fail --check-rendered
    openapi_copy.write_text(openapi_copy.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert exporter.main(["--check-rendered"]) == 1
    assert "openapi.json" in capsys.readouterr().err

    # Restore canonical JSON, then corrupt docs/API.md
    openapi_copy.write_bytes(exporter.OPENAPI_OUTPUT.read_bytes())
    doc_copy.write_text(
        doc_copy.read_text(encoding="utf-8").replace("OpenAPI Route Index", "Stale Route Index"),
        encoding="utf-8",
    )
    assert exporter.main(["--check-rendered"]) == 1
    assert "API.md" in capsys.readouterr().err


def test_update_api_doc_preserves_narrative_and_rejects_missing_markers():
    original = (
        "# Intro\n\n"
        "<!-- BEGIN GENERATED OPENAPI REFERENCE -->\nold\n"
        "<!-- END GENERATED OPENAPI REFERENCE -->\n\n"
        "## Narrative\n"
    )
    updated = exporter.update_api_doc(original, "new content\n")

    assert updated.startswith("# Intro\n\n<!-- BEGIN GENERATED OPENAPI REFERENCE -->\n\nnew content\n\n")
    assert updated.endswith("<!-- END GENERATED OPENAPI REFERENCE -->\n\n## Narrative\n")

    with pytest.raises(ValueError):
        exporter.update_api_doc("# No markers here\n", "new\n")

    inverted = "<!-- END GENERATED OPENAPI REFERENCE -->\n<!-- BEGIN GENERATED OPENAPI REFERENCE -->\n"
    with pytest.raises(ValueError):
        exporter.update_api_doc(inverted, "new\n")


def test_build_openapi_schema_does_not_create_data_files(monkeypatch, tmp_path):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "fresh-data"))
    monkeypatch.delenv("PCAP_HUNTER_API_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_FEED_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_AGENT_MODE", raising=False)

    schema = exporter.build_openapi_schema()

    assert schema["info"]["title"] == "PCAP Hunter Integrations API"
    assert not (tmp_path / "fresh-data").exists()


def _collect_dependency_names(dependant) -> set[str]:
    names: set[str] = set()
    for dep in dependant.dependencies:
        call = getattr(dep, "call", None)
        if call is not None:
            names.add(getattr(call, "__name__", ""))
        names.update(_collect_dependency_names(dep))
    return names


def _expected_auth_label(dep_names: set[str]) -> str:
    if "actor" in dep_names:
        return "case-scoped agent (`pha_`)"
    if "require_full_scope" in dep_names:
        return "`full`"
    if "require_feed_scope" in dep_names or "require_feed_or_full_scope" in dep_names:
        return "`feed` or `full`"
    return "none"


def _iter_api_routes(routes):
    from fastapi.routing import APIRoute

    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                candidate = getattr(ctx, "effective_route", None) or getattr(ctx, "original_route", None)
                if isinstance(candidate, APIRoute):
                    yield candidate


def _documented_operations(text: str, actual_auth: dict[tuple[str, str], str]) -> set[tuple[str, str]]:
    """Expand Markdown route references and trailing wildcards against mounted operations."""
    access = re.split(r"\*\*Not\*\*|Cannot|Passing a ", text, maxsplit=1)[0]
    operations = set()
    for methods, path in re.findall(r"`(?:(GET`/`DELETE|GET|POST|PUT|PATCH|DELETE) )?(/[^\s`]+)`", access):
        matches = {
            (method, mounted_path)
            for method, mounted_path in actual_auth
            if (not methods or method in methods.split("`/`"))
            and (mounted_path.startswith(path[:-1]) if path.endswith("*") else mounted_path == path)
        }
        # FastAPI serves these outside the OpenAPI route index.
        if path not in {"/docs", "/redoc", "/api/v1/openapi.json"}:
            assert matches, f"No mounted operation matches {methods} {path}"
        operations.update(matches)
    return operations


def _verify_prose_auth_contract(doc_text: str, actual_auth: dict[tuple[str, str], str]) -> None:
    prose = doc_text.partition(exporter.BEGIN_MARKER)[0]
    scopes = prose.split("### Credential Scopes & Access\n", 1)[1].split("\n### ", 1)[0]
    contract = prose.split("### Authentication & Runtime Error Contract\n", 1)[1]
    rows = dict(re.findall(r"^\| (.+?) \| (.+?) \|", scopes, re.MULTILINE))
    bullets = dict(re.findall(r"^  - \*\*(.+?):\*\* (.+)$", contract, re.MULTILINE))

    full = "`full`"
    feed = "`feed` or `full`"
    agent = "case-scoped agent (`pha_`)"
    for label, access in {
        "Unauthenticated": "none",
        "`full`-scope API key": full,
        "`feed` or `full` API key": feed,
        "Case-scoped agent credential (`pha_`)": agent,
    }.items():
        assert _documented_operations(bullets[label], actual_auth) == {
            operation for operation, auth in actual_auth.items() if auth == access
        }, label

    for label, access in {full: {full, feed}, "`feed`": {feed}, "Case-scoped agent (`pha_`)": {agent}}.items():
        assert _documented_operations(rows[label], actual_auth) == {
            operation for operation, auth in actual_auth.items() if auth in access
        }, label

    assert bullets["Case-scoped agent credential (`pha_`)"].endswith(
        "Passing a `full` or `phk_` key to any of these returns `401 invalid_agent_key`."
    ), "The case-scoped route contract must state that integration keys are rejected"


def _actual_mounted_auth() -> dict[tuple[str, str], str]:
    from unittest.mock import patch

    from app.api import app as api_app

    with (
        patch.object(api_app, "get_settings", exporter._export_settings),
        patch.object(api_app, "get_key_repo", exporter._DummyKeyRepo),
    ):
        app = api_app.create_app()

    actual_auth: dict[tuple[str, str], str] = {}
    for route in _iter_api_routes(app.routes):
        if not route.include_in_schema:
            continue
        dep_names = _collect_dependency_names(route.dependant)
        label = _expected_auth_label(dep_names)
        for method in route.methods:
            if method.lower() in {"get", "post", "put", "patch", "delete"}:
                actual_auth[(method.upper(), route.path)] = label
    return actual_auth


def test_documented_auth_mapping_matches_actual_router_dependencies():
    actual_auth = _actual_mounted_auth()
    doc_text = exporter.API_DOC.read_text(encoding="utf-8")
    prose_before_generated, _, generated_section = doc_text.partition(exporter.BEGIN_MARKER)

    # Parse the generated OpenAPI Route Index table rows
    documented_auth: dict[tuple[str, str], str] = {}
    for line in generated_section.splitlines():
        if not line.startswith("| ") or line.startswith("| Group |") or line.startswith("|---"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) == 6 and cells[1].startswith("`") and cells[2].startswith("`"):
            method = cells[1].strip("`")
            path = cells[2].strip("`")
            documented_auth[(method, path)] = cells[3]

    assert len(actual_auth) >= 35
    assert documented_auth == actual_auth
    _verify_prose_auth_contract(doc_text, actual_auth)
    assert "case_not_found" in prose_before_generated
    assert "json_request_too_large" in prose_before_generated
    assert "agent_audit_unavailable" in prose_before_generated


def test_prose_auth_verifier_rejects_full_key_claim_on_agent_routes():
    actual_auth = _actual_mounted_auth()
    doc_text = exporter.API_DOC.read_text(encoding="utf-8")

    # Widen the full-scope case path to include the agent-only analyses listing.
    bad_wildcard = doc_text.replace("`GET`/`DELETE /api/v1/cases/{case_id}`", "`/api/v1/cases/*`", 1)
    assert bad_wildcard != doc_text
    with pytest.raises(AssertionError, match="full"):
        _verify_prose_auth_contract(bad_wildcard, actual_auth)

    # Assign an agent-mounted analysis route to the `full` row in the scope table.
    bad_manifest = doc_text.replace(
        "POST /api/v1/analyses/{analysis_id}/supporting.zip`",
        "POST /api/v1/analyses/{analysis_id}/supporting.zip`, `GET /api/v1/analyses/{analysis_id}/manifest`",
        1,
    )
    assert bad_manifest != doc_text
    with pytest.raises(AssertionError, match="full"):
        _verify_prose_auth_contract(bad_manifest, actual_auth)

    # Keep the route lists intact but reverse the prose claim about integration keys.
    bad_credential = doc_text.replace(
        "Passing a `full` or `phk_` key to any of these returns `401 invalid_agent_key`.",
        "Passing a `full` key to any of these is accepted.",
        1,
    )
    assert bad_credential != doc_text
    with pytest.raises(AssertionError, match="integration keys"):
        _verify_prose_auth_contract(bad_credential, actual_auth)


def test_request_tracing_distinguishes_problem_documents_from_middleware_json(monkeypatch):
    from fastapi.testclient import TestClient

    from app.api import app as api_app

    monkeypatch.setattr(api_app, "get_settings", exporter._export_settings)
    monkeypatch.setattr(api_app, "get_key_repo", exporter._DummyKeyRepo)
    client = TestClient(api_app.create_app())
    headers = {"X-Request-ID": "recheck"}
    problem = client.get("/unknown-route", headers=headers)
    oversized = client.post(
        "/api/v1/admin/keys", content=b"x" * 65_537, headers={**headers, "Content-Type": "application/json"}
    )

    assert problem.status_code == 404
    assert problem.headers["Content-Type"] == "application/problem+json"
    assert problem.headers["X-Request-ID"] == problem.json()["request_id"] == "recheck"
    assert oversized.status_code == 413
    assert oversized.headers["X-Request-ID"] == "recheck"
    assert oversized.json() == {"detail": "json_request_too_large"}

    tracing = exporter.API_DOC.read_text(encoding="utf-8").split("### Request Tracing\n", 1)[1].split("\n---", 1)[0]
    assert "Every response includes an `X-Request-ID` header" in tracing
    assert "Problem documents include the same ID in their `request_id` field." in tracing
    assert "Bare JSON middleware errors carry it only in the response header." in tracing


def test_startup_requirement_documents_agent_mode_exception(monkeypatch, tmp_path):
    from dataclasses import replace

    from app.api import app as api_app
    from app.api.key_repository import KeyRepository

    settings = replace(exporter._export_settings(), main_key=None, feed_key=None)
    monkeypatch.setattr(api_app, "get_settings", lambda: settings)
    key_repo = KeyRepository(db_path=str(tmp_path / "api-keys.db"))
    monkeypatch.setattr(api_app, "get_key_repo", lambda: key_repo)
    monkeypatch.delenv("PCAP_HUNTER_AGENT_MODE", raising=False)
    with pytest.raises(api_app.NoKeysConfiguredError):
        api_app.create_app()
    monkeypatch.setenv("PCAP_HUNTER_AGENT_MODE", "1")
    api_app.create_app()

    startup = (
        exporter.API_DOC.read_text(encoding="utf-8").split("### Startup Requirement\n", 1)[1].split("\n### ", 1)[0]
    )
    assert "With `PCAP_HUNTER_AGENT_MODE=1`, the API can start without integration keys." in startup
