"""Integrations API OpenAPI snapshot and docs/API.md drift guards."""

from __future__ import annotations

import json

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
