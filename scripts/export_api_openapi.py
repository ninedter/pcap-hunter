"""Export the deterministic Integrations API OpenAPI schema and docs/API.md reference."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
OPENAPI_OUTPUT = REPO_ROOT / "docs/api/openapi.json"
API_DOC = REPO_ROOT / "docs/API.md"
BEGIN_MARKER = "<!-- BEGIN GENERATED OPENAPI REFERENCE -->"
END_MARKER = "<!-- END GENERATED OPENAPI REFERENCE -->"

_METHOD_ORDER = ("get", "post", "put", "patch", "delete", "head", "options")
_TAG_ORDER = (
    "health",
    "ingress",
    "findings",
    "egress",
    "admin",
    "agent administration",
    "agents",
)
_TAG_LABELS = {
    "health": "Health",
    "ingress": "Ingress (PCAPs, Jobs & Cases)",
    "findings": "Findings & Suppressions",
    "egress": "Egress (IOC Feeds)",
    "admin": "Admin (API Keys)",
    "agent administration": "Agent Administration",
    "agents": "Case-Scoped Agents",
}
_TAG_AUTH = {
    "health": "none",
    "ingress": "`full`",
    "findings": "`full`",
    "egress": "`feed` or `full`",
    "admin": "`full`",
    "agent administration": "`full`",
    "agents": "case-scoped agent (`pha_`)",
}


class _DummyKeyRepo:
    """In-memory stub so OpenAPI export never opens or creates SQLite files."""

    def count_active_keys(self, *, scope: str | None = None) -> int:
        return 1


def _export_settings() -> Any:
    """Return deterministic settings for schema generation without reading live env."""
    from app.api.settings import APISettings

    return APISettings(
        main_key="openapi-export-placeholder",
        feed_key=None,
        host="127.0.0.1",
        port=8000,
        workers=1,
        queue_depth=100,
        max_pcap_bytes=2 * 1024**3,
        upload_timeout_seconds=600,
        pcap_ttl_days=7,
        artifact_ttl_days=30,
        job_ttl_days=30,
        require_https=False,
        cors_origins=[],
    )


def build_openapi_schema() -> dict[str, Any]:
    """Build the current Integrations API OpenAPI document from app.api.app:create_app."""
    from app.api import app as api_app

    with (
        patch.object(api_app, "get_settings", _export_settings),
        patch.object(api_app, "get_key_repo", _DummyKeyRepo),
    ):
        app = api_app.create_app()
    return app.openapi()


def render_openapi_json(schema: dict[str, Any] | None = None) -> bytes:
    """Return stable UTF-8 JSON bytes for the Integrations API OpenAPI document."""
    doc = build_openapi_schema() if schema is None else schema
    return (json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _escape_cell(text: str) -> str:
    """Escape markdown table cell text and collapse newlines."""
    cleaned = " ".join(str(text).splitlines()).strip()
    return cleaned.replace("|", "\\|")


def _ref_name(ref: str) -> str:
    return ref.rsplit("/", 1)[-1]


def _format_type(schema: dict[str, Any] | None) -> str:
    """Format an OpenAPI 3.1 schema snippet into a concise type string."""
    if not schema:
        return "any"
    if "$ref" in schema:
        return f"`{_ref_name(schema['$ref'])}`"
    if "anyOf" in schema:
        parts: list[str] = []
        nullable = False
        for branch in schema["anyOf"]:
            if branch.get("type") == "null":
                nullable = True
            else:
                parts.append(_format_type(branch))
        base = " \\| ".join(dict.fromkeys(parts)) if parts else "any"
        return f"{base} (nullable)" if nullable else base
    if "oneOf" in schema:
        parts = [_format_type(branch) for branch in schema["oneOf"]]
        return " \\| ".join(dict.fromkeys(parts))
    schema_type = schema.get("type")
    if schema_type == "array":
        item_type = _format_type(schema.get("items"))
        return f"array[{item_type}]"
    if schema_type == "string":
        if schema.get("format") == "binary" or schema.get("contentMediaType") == "application/octet-stream":
            return "binary file"
        if schema.get("format"):
            return f"string ({schema['format']})"
        return "string"
    if isinstance(schema_type, list):
        return " \\| ".join(str(t) for t in schema_type)
    if schema_type:
        return str(schema_type)
    return "object" if "properties" in schema else "any"


def _extract_constraints(schema: dict[str, Any] | None) -> list[str]:
    """Collect validation constraints (enum, range, length, pattern) from a schema."""
    if not schema:
        return []
    if "anyOf" in schema:
        non_null = [branch for branch in schema["anyOf"] if branch.get("type") != "null"]
        if len(non_null) == 1:
            return _extract_constraints(non_null[0])
    notes: list[str] = []
    if "enum" in schema:
        vals = ", ".join(f"`{v}`" for v in schema["enum"])
        notes.append(f"enum: {vals}")
    if "minimum" in schema or "maximum" in schema:
        low = schema.get("minimum")
        high = schema.get("maximum")
        if low is not None and float(low).is_integer():
            low = int(low)
        if high is not None and float(high).is_integer():
            high = int(high)
        if low is not None and high is not None:
            notes.append(f"range: {low}..{high}")
        elif low is not None:
            notes.append(f"min: {low}")
        elif high is not None:
            notes.append(f"max: {high}")
    if "minLength" in schema or "maxLength" in schema:
        low = schema.get("minLength")
        high = schema.get("maxLength")
        if low is not None and high is not None:
            notes.append(f"length: {low}..{high}")
        elif low is not None:
            notes.append(f"minLength: {low}")
        elif high is not None:
            notes.append(f"maxLength: {high}")
    if "minItems" in schema or "maxItems" in schema:
        low = schema.get("minItems")
        high = schema.get("maxItems")
        if low is not None and high is not None:
            notes.append(f"items: {low}..{high}")
        elif low is not None:
            notes.append(f"minItems: {low}")
        elif high is not None:
            notes.append(f"maxItems: {high}")
    if "pattern" in schema:
        notes.append(f"pattern: `{schema['pattern']}`")
    if schema.get("type") == "array" and isinstance(schema.get("items"), dict) and "enum" in schema["items"]:
        vals = ", ".join(f"`{v}`" for v in schema["items"]["enum"])
        notes.append(f"items enum: {vals}")
    return notes


def _format_default(schema: dict[str, Any] | None) -> str:
    if not schema or "default" not in schema:
        return "—"
    value = schema["default"]
    if value is None:
        return "`null`"
    if isinstance(value, bool):
        return "`true`" if value else "`false`"
    if isinstance(value, (int, float)):
        return f"`{value}`"
    if isinstance(value, str):
        return f'`"{value}"`' if value else '`""`'
    return f"`{json.dumps(value, sort_keys=True, ensure_ascii=False)}`"


def _tag_sort_key(tag: str) -> tuple[int, str]:
    lowered = tag.lower()
    if lowered in _TAG_ORDER:
        return (_TAG_ORDER.index(lowered), lowered)
    return (len(_TAG_ORDER), lowered)


def _method_sort_key(method: str) -> tuple[int, str]:
    lowered = method.lower()
    if lowered in _METHOD_ORDER:
        return (_METHOD_ORDER.index(lowered), lowered)
    return (len(_METHOD_ORDER), lowered)


def _format_response_schema(response: dict[str, Any]) -> str:
    content = response.get("content") or {}
    if not content:
        return "—"
    parts: list[str] = []
    for media_type in sorted(content):
        media_schema = content[media_type].get("schema") or {}
        if "$ref" in media_schema:
            parts.append(f"`{media_type}` (`{_ref_name(media_schema['$ref'])}`)")
        elif media_schema:
            parts.append(f"`{media_type}` ({_format_type(media_schema)})")
        else:
            parts.append(f"`{media_type}`")
    return ", ".join(parts)


def render_markdown_reference(schema: dict[str, Any] | None = None) -> str:
    """Render the deterministic OpenAPI reference section for docs/API.md."""
    doc = build_openapi_schema() if schema is None else schema
    info = doc.get("info") or {}
    api_version = info.get("version", "unknown")
    openapi_version = doc.get("openapi", "3.1.0")
    paths = doc.get("paths") or {}
    schemas = (doc.get("components") or {}).get("schemas") or {}

    grouped: dict[str, list[tuple[str, str, dict[str, Any]]]] = defaultdict(list)
    for path in sorted(paths):
        path_item = paths[path]
        for method in sorted(path_item, key=_method_sort_key):
            if method.lower() not in _METHOD_ORDER:
                continue
            operation = path_item[method]
            tags = operation.get("tags") or ["health"]
            grouped[tags[0]].append((method.upper(), path, operation))

    ordered_tags = sorted(grouped, key=_tag_sort_key)

    lines: list[str] = [
        f"> **Generated from `app.api.app:create_app`** (API `{api_version}`, OpenAPI `{openapi_version}`; "
        "snapshot: [`docs/api/openapi.json`](api/openapi.json)). "
        "Regenerate after route or schema changes with `PYTHONPATH=. python scripts/export_api_openapi.py`. "
        "Status codes below are **schema-declared** by FastAPI/OpenAPI only; authentication middleware, "
        "rate limiting, and route dependencies also return runtime status codes (such as `401`, `403`, `404`, "
        "`409`, `413`, `415`, `429`, and `503`) as RFC 7807 `application/problem+json` — except "
        "`AgentBoundaryMiddleware`'s bare JSON `413 json_request_too_large`, `415 json_content_type_required` "
        "and `503 agent_audit_unavailable`.",
        "",
        "### OpenAPI Route Index",
        "",
        "| Group | Method | Path | Auth | Summary | Schema-Declared Statuses |",
        "|-------|--------|------|------|---------|--------------------------|",
    ]

    for tag in ordered_tags:
        label = _TAG_LABELS.get(tag.lower(), tag)
        auth = _TAG_AUTH.get(tag.lower(), "see route docs")
        for method, path, op in grouped[tag]:
            summary = _escape_cell(op.get("summary") or "")
            codes = ", ".join(f"`{code}`" for code in sorted(op.get("responses") or {}))
            lines.append(f"| {_escape_cell(label)} | `{method}` | `{path}` | {auth} | {summary} | {codes} |")

    lines.extend(["", "### OpenAPI Operations", ""])

    for tag in ordered_tags:
        label = _TAG_LABELS.get(tag.lower(), tag)
        lines.append(f"#### {label} (OpenAPI)")
        lines.append("")
        for method, path, op in grouped[tag]:
            summary = (op.get("summary") or "").strip()
            heading = f"**`{method} {path}`**"
            if summary:
                heading = f"{heading} — {summary}"
            lines.append(heading)
            lines.append("")

            description = (op.get("description") or "").strip()
            if description:
                lines.append(" ".join(line.strip() for line in description.splitlines() if line.strip()))
                lines.append("")

            params = op.get("parameters") or []
            if params:
                lines.extend(
                    [
                        "| Parameter | In | Type | Required | Default | Notes |",
                        "|-----------|----|------|----------|---------|-------|",
                    ]
                )
                for param in params:
                    p_schema = param.get("schema") or {}
                    notes = _extract_constraints(p_schema)
                    if param.get("description"):
                        notes.append(param["description"])
                    lines.append(
                        "| "
                        + " | ".join(
                            [
                                f"`{param['name']}`",
                                f"`{param.get('in', '')}`",
                                _format_type(p_schema),
                                "yes" if param.get("required") else "no",
                                _format_default(p_schema),
                                _escape_cell("; ".join(notes)) if notes else "—",
                            ]
                        )
                        + " |"
                    )
                lines.append("")

            req_body = op.get("requestBody")
            if req_body:
                content = req_body.get("content") or {}
                for media_type in sorted(content):
                    body_schema = content[media_type].get("schema") or {}
                    req_flag = "required" if req_body.get("required") else "optional"
                    if "$ref" in body_schema:
                        ref_label = _ref_name(body_schema["$ref"])
                        lines.append(f"Request body ({req_flag}): `{media_type}` — schema `{ref_label}`.")
                        lines.append("")
                    elif body_schema.get("properties"):
                        lines.append(f"Request body ({req_flag}): `{media_type}`")
                        lines.append("")
                        lines.extend(
                            [
                                "| Field | Type | Required | Default | Notes |",
                                "|-------|------|----------|---------|-------|",
                            ]
                        )
                        req_fields = set(body_schema.get("required") or [])
                        for prop_name, prop_schema in sorted(body_schema["properties"].items()):
                            notes = _extract_constraints(prop_schema)
                            if prop_schema.get("description"):
                                notes.append(prop_schema["description"])
                            lines.append(
                                "| "
                                + " | ".join(
                                    [
                                        f"`{prop_name}`",
                                        _format_type(prop_schema),
                                        "yes" if prop_name in req_fields else "no",
                                        _format_default(prop_schema),
                                        _escape_cell("; ".join(notes)) if notes else "—",
                                    ]
                                )
                                + " |"
                            )
                        lines.append("")
                    else:
                        lines.append(f"Request body ({req_flag}): `{media_type}` ({_format_type(body_schema)}).")
                        lines.append("")

            responses = op.get("responses") or {}
            if responses:
                resp_parts = [
                    f"`{code}` ({_escape_cell(resp.get('description') or '')}: {_format_response_schema(resp)})"
                    for code, resp in sorted(responses.items())
                ]
                lines.append("Schema-declared responses: " + "; ".join(resp_parts) + ".")
                lines.append("")

    if schemas:
        lines.extend(["### OpenAPI Component Schemas", ""])
        for name in sorted(schemas):
            obj = schemas[name]
            props = obj.get("properties") or {}
            req_fields = set(obj.get("required") or [])
            lines.append(f"**`{name}`**")
            lines.append("")
            if props:
                lines.extend(
                    [
                        "| Field | Type | Required | Default | Notes |",
                        "|-------|------|----------|---------|-------|",
                    ]
                )
                for prop_name, prop_schema in sorted(props.items()):
                    notes = _extract_constraints(prop_schema)
                    if prop_schema.get("description"):
                        notes.append(prop_schema["description"])
                    lines.append(
                        "| "
                        + " | ".join(
                            [
                                f"`{prop_name}`",
                                _format_type(prop_schema),
                                "yes" if prop_name in req_fields else "no",
                                _format_default(prop_schema),
                                _escape_cell("; ".join(notes)) if notes else "—",
                            ]
                        )
                        + " |"
                    )
                lines.append("")
            else:
                lines.append(f"Type: {_format_type(obj)}.")
                lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def update_api_doc(existing_text: str, rendered_block: str) -> str:
    """Replace the generated OpenAPI section between markers in docs/API.md."""
    start_idx = existing_text.find(BEGIN_MARKER)
    end_idx = existing_text.find(END_MARKER)
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        raise ValueError(f"Expected {BEGIN_MARKER!r} followed by {END_MARKER!r} in {API_DOC}")
    before = existing_text[: start_idx + len(BEGIN_MARKER)]
    after = existing_text[end_idx:]
    return f"{before}\n\n{rendered_block}\n{after}"


def main(argv: list[str] | None = None) -> int:
    """Export or verify the Integrations API OpenAPI snapshot and docs/API.md section."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if docs/api/openapi.json or the generated section in docs/API.md is out of date",
    )
    parser.add_argument(
        "--check-rendered",
        action="store_true",
        help="stdlib-only check that docs/api/openapi.json is canonical JSON and docs/API.md matches it",
    )
    args = parser.parse_args(argv)

    if args.check_rendered:
        ok = True
        if not OPENAPI_OUTPUT.is_file():
            sys.stderr.write(f"drift: {OPENAPI_OUTPUT} is missing\n")
            return 1
        raw_bytes = OPENAPI_OUTPUT.read_bytes()
        try:
            schema = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"drift: {OPENAPI_OUTPUT} is not valid UTF-8 JSON: {exc}\n")
            return 1
        if render_openapi_json(schema) != raw_bytes:
            sys.stderr.write(f"drift: {OPENAPI_OUTPUT} is not canonically formatted\n")
            ok = False
        rendered_md = render_markdown_reference(schema)
        current_doc = API_DOC.read_text(encoding="utf-8")
        expected_doc = update_api_doc(current_doc, rendered_md)
        if current_doc != expected_doc:
            sys.stderr.write(f"drift: generated OpenAPI section in {API_DOC} is out of date\n")
            ok = False
        return 0 if ok else 1

    schema = build_openapi_schema()
    rendered_json = render_openapi_json(schema)
    rendered_md = render_markdown_reference(schema)
    current_doc = API_DOC.read_text(encoding="utf-8")
    expected_doc = update_api_doc(current_doc, rendered_md)

    if args.check:
        ok = True
        if not OPENAPI_OUTPUT.is_file() or OPENAPI_OUTPUT.read_bytes() != rendered_json:
            sys.stderr.write(f"drift: {OPENAPI_OUTPUT} does not match app.api.app:create_app\n")
            ok = False
        if current_doc != expected_doc:
            sys.stderr.write(f"drift: generated OpenAPI section in {API_DOC} is out of date\n")
            ok = False
        return 0 if ok else 1

    OPENAPI_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OPENAPI_OUTPUT.write_bytes(rendered_json)
    API_DOC.write_text(expected_doc, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
