"""Production PCAP Hunter web workbench.

The React shell is served from the same local-only process as its UI API so the
approved prototype can become the real product without browser-side API keys.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import pathlib
import re
import secrets
import sqlite3
import threading
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, nullcontext
from datetime import date, datetime
from itertools import islice
from typing import Any
from urllib.parse import quote, urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from app import config as C
from app.api.deps import get_queue, get_repo, get_settings
from app.api.queue import (
    LMSTUDIO_PLACEHOLDER_KEY,
    OPENAI_DEFAULT_BASE_URL,
    JobSubmission,
    QueueFullError,
    default_llm_base_url,
    resolve_llm_api_key,
    url_origin,
)
from app.api.routers.cases import build_case_report_html, build_case_report_response, case_payload
from app.api.routers.findings import SuppressionRequest, create_suppression, finding_payload
from app.api.upload_stream import stream_capture_multipart
from app.contracts.blobs import JsonValue as StoredJsonValue
from app.contracts.blobs import normalize_json
from app.contracts.ui import (
    UiBootstrapResponse,
    UiCaseDetail,
    UiGeoLocation,
    UiIdResponse,
    UiItemsResponse,
    UiJobsResponse,
    UiModelsResponse,
    UiNoteCreated,
    UiSettingsError,
    UiSettingsResponse,
    UiSettingsSaved,
    UiSubmitResponse,
    UiSubscriptionStatus,
    UiSuppressionCreated,
    UiWhoisResponse,
    UiWorkbenchFindingsResponse,
)
from app.database.models import Case, CaseStatus, Severity
from app.llm import subscription
from app.llm.providers import AUTH_MODES, AUTH_SUBSCRIPTION
from app.llm.subscription_cli import (
    CLAUDE_MODEL_ALIASES,
    CLI_FOR_PROVIDER,
    CLI_LABELS,
    SubscriptionCliError,
    validate_model,
)
from app.security.egress import EgressDenied, EgressPolicy, require_intel_egress, require_llm_probe_egress
from app.services.jobs import jobs_lifespan
from app.services.paths import DataPaths
from app.services.settings import RunSettings, effective_option_snapshot, read_trusted_egress_policy
from app.utils.config_manager import (
    MIN_PROVIDER_KEY_LENGTH,
    SENSITIVE_KEYS,
    get_config_manager,
    usable_stored_provider_key,
)
from app.utils.geo_data import get_cities, get_continents, get_countries, get_location_details
from app.utils.network_utils import _validate_domain, get_whois_info, is_public_ipv4
from app.web.agent_routes import router as local_agent_router
from app.web.lineage_routes import router as lineage_router
from app.web.process_pair_routes import router as process_pair_router
from app.web.security import LocalWorkbenchMiddleware, query_without_token
from app.web.state import build_workbench_state, public_config, serialize_jobs, ui_case_times

logger = logging.getLogger(__name__)

STATIC_DIR = pathlib.Path(__file__).with_name("static")
# RFC 3986 path characters kept as they are when a request path is echoed into a
# Location header. Everything else is percent-encoded, including the backslash
# that browsers read as a slash and the tab and newline they silently drop.
_LOCATION_PATH_SAFE = "/!$&'()*+,;=:@"
# A path or query echoed as received keeps its own percent-escapes, so "%" stays.
_LOCATION_RAW_PATH_SAFE = _LOCATION_PATH_SAFE + "%"
_LOCATION_QUERY_SAFE = _LOCATION_RAW_PATH_SAFE + "?"
# The separators the route reads as the leading "/" of the decoded path: a
# literal slash, or an encoded one that decodes to it.
_LEADING_SEPARATORS = re.compile(rb"^(?:/|%2[fF])+")
UPLOADS_DIR_DEFAULT = DataPaths.resolve(environ={}).uploads
MAX_CAPTURE_FILES = 50
MAX_CAPTURE_TOTAL_BYTES = C.UPLOAD_MAX_BATCH_BYTES
_UI_UPLOAD_REQUEST_BODY = {
    "required": True,
    "content": {
        "multipart/form-data": {
            "schema": {
                "type": "object",
                "required": ["files"],
                "properties": {"files": {"type": "array", "items": {"type": "string", "format": "binary"}}},
            }
        }
    },
}
CONFIG_KEYS = {
    "cfg_egress_policy",
    "cfg_llm_endpoint",
    "cfg_llm_model",
    "cfg_llm_language",
    "cfg_llm_provider",
    "cfg_llm_context_window",
    "cfg_llm_unlimited_context",
    "cfg_openai_model",
    "cfg_openai_base_url",
    "cfg_anthropic_model",
    "cfg_openai_auth_mode",
    "cfg_anthropic_auth_mode",
    "cfg_openai_subscription_model",
    "cfg_anthropic_subscription_model",
    "cfg_pyshark_limit",
    "cfg_osint_top_ips",
    "cfg_osint_cache_enabled",
    "cfg_detection_profile",
    "cfg_yara_rules_dir",
    "cfg_zeek_bin",
    "cfg_tshark_bin",
    "cfg_home_lat",
    "cfg_home_lon",
    "cfg_home_continent",
    "cfg_home_country",
    "cfg_home_city",
    *SENSITIVE_KEYS,
}

_LLM_PROVIDERS = {"lmstudio", "openai", "anthropic"}
_LLM_PROVIDER_LABELS = {
    "lmstudio": "LM Studio",
    "openai": "OpenAI",
    "anthropic": "Anthropic",
}
_LLM_MODEL_LIMIT = 100
_AUTH_MODE_SETTINGS = {"cfg_openai_auth_mode", "cfg_anthropic_auth_mode"}
_SUBSCRIPTION_MODEL_SETTINGS = {"cfg_openai_subscription_model", "cfg_anthropic_subscription_model"}
_LEGACY_BINARY_SETTINGS = {"cfg_zeek_bin", "cfg_tshark_bin"}


def _draft_value(payload: dict[str, Any], key: str, saved_value: Any) -> str:
    """Use a non-empty browser draft, otherwise the saved value.

    Connection checks must be useful before users save settings.  Draft values
    are deliberately kept request-local and never passed to the config manager.
    """
    if key in payload and payload[key] is not None:
        if not isinstance(payload[key], str):
            raise HTTPException(status_code=422, detail=f"{key}_must_be_a_string")
        value = payload[key].strip()
        if value:
            return value
    return str(saved_value or "").strip()


def _model_ids(response: Any) -> list[str]:
    """Extract a bounded, stable list of model IDs from either provider SDK."""
    items = getattr(response, "data", response)
    ids: set[str] = set()
    for item in islice(items, _LLM_MODEL_LIMIT):
        value = item if isinstance(item, str) else getattr(item, "id", "")
        model_id = str(value).strip()
        if model_id:
            ids.add(model_id)
    return sorted(ids)[:_LLM_MODEL_LIMIT]


_NUMERIC_HOST_PART = re.compile(r"0[xX][0-9a-fA-F]*|[0-9]*")


def _validated_model_base_url(value: str) -> str:
    """Accept only normal HTTP(S) API URLs before an SDK opens a connection.

    Loopback and private addresses stay allowed (LM Studio on localhost, a LAN host or
    ``host.docker.internal``). Link-local (cloud metadata), unspecified and multicast
    addresses are refused, including when written as an IPv4-mapped IPv6 literal or in
    a non-canonical numeric form.
    """
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid_model_api_url") from exc
    hostname = parsed.hostname or ""
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or not hostname
        or hostname != hostname.strip()
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        and not 1 <= port <= 65535
    ):
        raise HTTPException(status_code=422, detail="invalid_model_api_url")
    if parsed.query or parsed.fragment:
        raise HTTPException(status_code=422, detail="invalid_model_api_url")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        # Not a canonical IP literal. Resolvers still read bare integers, hex/octal parts
        # and short dotted forms as IPv4 (``2852039166``, ``0xa9fea9fe``, ``169.254.43518``),
        # which would slip past the address checks below, so a host made only of numeric
        # parts must be a canonical dotted quad. No DNS resolution is performed.
        parts = hostname.rstrip(".").split(".")
        if all(_NUMERIC_HOST_PART.fullmatch(part) for part in parts):
            raise HTTPException(status_code=422, detail="invalid_model_api_url") from None
    else:
        # ``::ffff:169.254.169.254`` reaches the IPv4 address it wraps.
        address = getattr(address, "ipv4_mapped", None) or address
        if address.is_link_local or address.is_unspecified or address.is_multicast:
            raise HTTPException(status_code=422, detail="invalid_model_api_url")
    return value


def _destination_key(payload, saved_key, base_url, saved_url):
    explicit = _draft_value(payload, "api_key", "")
    if explicit:
        return explicit
    # A stored key belongs only to its saved destination, never a new draft URL.
    return str(saved_key or "") if base_url.rstrip("/") == saved_url.rstrip("/") else ""


# ---- Settings validation -------------------------------------------------

_SETTINGS_TEXT_MAX = 2048
_INT_SETTINGS: dict[str, tuple[int, int]] = {
    "cfg_pyshark_limit": (0, 1_000_000_000),
    "cfg_osint_top_ips": (0, 1000),
    "cfg_llm_context_window": (C.LLM_CONTEXT_WINDOW_MIN, C.LLM_CONTEXT_WINDOW_MAX),
}
_FLOAT_SETTINGS: dict[str, tuple[float, float]] = {
    "cfg_home_lat": (-90.0, 90.0),
    "cfg_home_lon": (-180.0, 180.0),
}
_BOOL_SETTINGS = {"cfg_llm_unlimited_context", "cfg_osint_cache_enabled"}
# Provider base URL -> the stored credential that is only valid for that host.
_BASE_URL_SECRETS = {
    "cfg_openai_base_url": "cfg_openai_cloud_key",
    "cfg_llm_endpoint": "cfg_openai_key",
}
_OPENAI_DEFAULT_BASE_URL = OPENAI_DEFAULT_BASE_URL
# In-process guard for load-mutate-save; the config manager's own file lock
# (re-entrant, cross-process) is taken as well when it is available.
_SETTINGS_LOCK = threading.Lock()


class _SettingError(ValueError):
    """A single rejected settings field (message is safe to show the user)."""


def _coerce_setting(key: str, value: Any) -> Any:
    """Validate one settings value and return its normalised form.

    Raises:
        _SettingError: With a user-facing message when the value is the wrong
            type or out of range for ``key``.
    """
    if key in _INT_SETTINGS:
        low, high = _INT_SETTINGS[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise _SettingError("must be a whole number")
        if isinstance(value, float) and (not math.isfinite(value) or value != int(value)):
            raise _SettingError("must be a whole number")
        number = int(value)
        if not low <= number <= high:
            raise _SettingError(f"must be between {low} and {high}")
        return number
    if key in _FLOAT_SETTINGS:
        low, high = _FLOAT_SETTINGS[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise _SettingError("must be a number")
        if not low <= value <= high:
            raise _SettingError(f"must be between {low:g} and {high:g}")
        return float(value)
    if key in _BOOL_SETTINGS:
        if not isinstance(value, bool):
            raise _SettingError("must be true or false")
        return value
    if not isinstance(value, str):
        raise _SettingError("must be text")
    if len(value) > _SETTINGS_TEXT_MAX:
        raise _SettingError(f"must be at most {_SETTINGS_TEXT_MAX} characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise _SettingError("must not contain control characters")
    if key == "cfg_llm_provider" and value not in _LLM_PROVIDERS:
        raise _SettingError("must be one of: " + ", ".join(sorted(_LLM_PROVIDERS)))
    if key == "cfg_egress_policy" and value not in {policy.value for policy in EgressPolicy}:
        raise _SettingError("must be one of: offline, intel-only, full")
    if key in _AUTH_MODE_SETTINGS and value not in AUTH_MODES:
        raise _SettingError("must be one of: " + ", ".join(AUTH_MODES))
    if key in _SUBSCRIPTION_MODEL_SETTINGS:
        try:
            return validate_model(value)
        except SubscriptionCliError as exc:
            raise _SettingError(exc.message) from exc
    if key in _BASE_URL_SECRETS:
        value = value.strip()
        if value:
            try:
                _validated_model_base_url(value)
            except HTTPException as exc:
                raise _SettingError("must be a plain http(s) API URL without credentials, query, or fragment") from exc
    return value


def _effective_base_url(key: str, value: Any) -> str:
    """The URL a worker would actually call for this setting (blank = default)."""
    text = str(value or "").strip()
    if text:
        return text
    return default_llm_base_url("openai" if key == "cfg_openai_base_url" else "lmstudio")


# Shared with the worker, which applies the same origin rule to environment-supplied keys.
_url_origin = url_origin


def _apply_settings_update(current: dict[str, Any], payload: dict[str, Any]) -> tuple[dict[str, str], list[str]]:
    """Validate ``payload`` and merge it into ``current`` in place.

    The browser sends edited fields only.
    Unknown keys are ignored, ``null`` leaves a value unchanged, and a blank
    secret keeps the stored one.

    A stored provider key is bound to the host it was saved for. When a save
    moves a provider's base URL to a different origin without supplying a new
    key in the same request, the stored key is cleared rather than later sent
    to the new host.

    Args:
        current: Stored configuration (mutated only when there are no errors).
        payload: Browser-submitted settings object.

    Returns:
        ``(errors, cleared_keys)`` — per-field messages, and the secrets that
        were cleared because their provider's host changed.
    """
    errors: dict[str, str] = {}
    updates: dict[str, Any] = {}
    for key, value in payload.items():
        if key in _LEGACY_BINARY_SETTINGS:
            errors[key] = "not supported by the v3 workbench"
            continue
        if key not in CONFIG_KEYS or value is None:
            continue
        if isinstance(value, str) and re.search(r"\[[A-Z][A-Z ]* (?:\d{2,}|REDACTED)\]", value):
            errors[key] = "replace the privacy placeholder with an actual value"
            continue
        if key in SENSITIVE_KEYS:
            if not isinstance(value, str):
                errors[key] = "must be text"
            elif len(value) > _SETTINGS_TEXT_MAX or any(ord(char) < 32 or ord(char) == 127 for char in value):
                errors[key] = "is not a valid key value"
            elif value.strip() and len(value.strip()) < MIN_PROVIDER_KEY_LENGTH:
                errors[key] = f"must be at least {MIN_PROVIDER_KEY_LENGTH} characters"
            elif value.strip():
                updates[key] = value.strip()
            continue
        if value == current.get(key) and type(value) is type(current.get(key)):
            continue  # unchanged echo of the stored value, nothing to validate or bind
        try:
            updates[key] = _coerce_setting(key, value)
        except _SettingError as exc:
            errors[key] = str(exc)
    if errors:
        return errors, []

    cleared: list[str] = []
    for url_key, secret_key in _BASE_URL_SECRETS.items():
        if url_key not in updates or secret_key in updates or not current.get(secret_key):
            continue
        before = _url_origin(_effective_base_url(url_key, current.get(url_key)))
        after = _url_origin(_effective_base_url(url_key, updates[url_key]))
        if before != after:
            updates[secret_key] = ""
            cleared.append(secret_key)
    current.update(updates)
    return {}, cleared


async def _json_object(request: Request, *, detail: str = "json_object_required") -> dict[str, Any]:
    """Read a JSON object body; malformed JSON is 400 and any other JSON type is 422."""
    try:
        payload = await request.json()
    except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError
        raise HTTPException(status_code=400, detail="invalid_json") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail=detail)
    return payload


def _discover_llm_models(provider: str, *, base_url: str, api_key: str) -> list[str]:
    """Call a provider's official model-list API without persisting secrets."""
    import httpx

    transport = httpx.Client(follow_redirects=False, trust_env=False, timeout=C.LLM_PROBE_TIMEOUT_SECONDS)
    if provider == "anthropic":
        import anthropic

        client = anthropic.Anthropic(
            api_key=api_key,
            base_url="https://api.anthropic.com",
            http_client=transport,
            timeout=C.LLM_PROBE_TIMEOUT_SECONDS,
        )
        try:
            return _model_ids(client.models.list(limit=_LLM_MODEL_LIMIT))
        finally:
            client.close()

    from app.llm import client as llm_client

    normalized_url = llm_client._normalize_base_url(
        base_url,
        local_compatible=provider == "lmstudio",
    )
    client = llm_client.OpenAI(
        base_url=normalized_url,
        # LM Studio accepts an arbitrary key, but cloud OpenAI must receive
        # only an actual configured key. The route rejects its empty-key case.
        api_key=(api_key or "lm-studio") if provider == "lmstudio" else api_key,
        timeout=C.LLM_PROBE_TIMEOUT_SECONDS,
        http_client=transport,
    )
    try:
        return _model_ids(client.models.list())
    finally:
        client.close()


def _enforce_llm_probe_egress(
    policy: EgressPolicy, provider: str, base_url: str, *, auth_mode: str = "api_key"
) -> None:
    try:
        require_llm_probe_egress(policy, provider, base_url, auth_mode)
    except EgressDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    if app.state.generated_ui_token:
        logger.warning("Workbench launch URL: http://localhost:8501/?token=%s", app.state.generated_ui_token)
    async with jobs_lifespan(get_repo(), get_settings().workers):
        yield


def _uploads_dir() -> pathlib.Path:
    path = DataPaths.resolve().uploads
    path.mkdir(parents=True, exist_ok=True)
    return path


def _pipeline_options(include_llm: bool, egress_policy: EgressPolicy | str | None = None) -> dict[str, Any]:
    manager = get_config_manager()
    load_saved = getattr(manager, "load_saved", None)
    try:
        saved = load_saved() if callable(load_saved) else manager.load()
    except (OSError, ValueError):
        logger.warning("Saved run settings unavailable; using submission and environment values")
        saved = {}
    explicit: dict[str, object] = {"llm_enabled": include_llm}
    if egress_policy is not None:
        explicit["egress_policy"] = EgressPolicy(egress_policy).value
    elif saved.get("cfg_egress_policy") is not None:
        try:
            EgressPolicy(saved["cfg_egress_policy"])
        except ValueError:
            logger.warning("Invalid saved egress policy; using offline")
            saved = {**saved, "cfg_egress_policy": EgressPolicy.OFFLINE.value}
    try:
        resolved = RunSettings.resolve(explicit=explicit, saved=saved, environ=os.environ)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid_run_settings") from exc
    return effective_option_snapshot(resolved)


def _json_safe_whois(value: Any) -> Any:
    """Convert python-whois/RDAP values to a JSON-friendly shape."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): _json_safe_whois(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe_whois(item) for item in value]
    return str(value)


def _bounded_whois_record(value: dict[str, Any]) -> dict[str, StoredJsonValue]:
    """Cap this standalone projection with an explicit HTTP response."""
    normalized = normalize_json(_json_safe_whois(value))
    if not isinstance(normalized, dict):
        raise HTTPException(status_code=502, detail="invalid_whois_record")
    if len(json.dumps(normalized, ensure_ascii=True, allow_nan=False).encode()) > 4 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="whois_record_exceeds_response_limit")
    return normalized


def _allowed_capture_path(value: str) -> pathlib.Path:
    """Resolve a browser-submitted path without escaping configured capture roots."""
    candidate = pathlib.Path(value).expanduser().resolve()
    if candidate.suffix.lower() not in {".pcap", ".pcapng"} or not candidate.is_file():
        raise HTTPException(status_code=422, detail=f"Capture path is not a readable PCAP file: {value}")
    # The configured data root is resolved for each request; the remaining
    # public capture roots retain their legacy policy from app.config.
    allowed_roots = (DataPaths.resolve().root, *C.ALLOWED_PCAP_DIRS[1:])
    for allowed in allowed_roots:
        try:
            candidate.relative_to(pathlib.Path(allowed).resolve())
            return candidate
        except ValueError:
            continue
    raise HTTPException(status_code=403, detail=f"Capture path is outside the allowed data directories: {value}")


def _new_workbench_case_id() -> str:
    repo = get_repo()
    for _ in range(4):
        candidate = uuid.uuid4().hex
        if repo.get_case(candidate) is None:
            return candidate
    raise HTTPException(409, "case_id_conflict")


def _submit_batch(
    case: Case, paths: list[pathlib.Path], names: list[str], include_llm: bool, policy: EgressPolicy | None
) -> dict[str, Any]:
    options = _pipeline_options(include_llm, policy)
    submissions = [
        JobSubmission(case_id=case.id, pcap_path=str(path), options=options | {"display_name": name})
        for path, name in zip(paths, names, strict=True)
    ]
    try:
        ids = get_queue().enqueue_case(case, submissions)
    except QueueFullError as exc:
        raise HTTPException(503, "analysis_queue_full") from exc
    except sqlite3.IntegrityError as exc:
        if exc.sqlite_errorname == "SQLITE_CONSTRAINT_PRIMARYKEY":
            raise HTTPException(409, "submission_id_conflict") from exc
        raise
    return {"case_id": case.id, "jobs": [{"job_id": jid, "name": name} for jid, name in zip(ids, names, strict=True)]}


def _create_batch_case(names: list[str], *, path_submission: bool = False, case_id: str | None = None) -> Case:
    case_id = case_id or _new_workbench_case_id()
    title = names[0] if len(names) == 1 else f"Batch analysis · {len(names)} captures"
    return Case(
        id=case_id,
        title=title,
        status=CaseStatus.IN_PROGRESS,
        severity=Severity.LOW,
        tags=["ui-path" if path_submission else "ui-batch"] if len(names) > 1 else ["ui"],
    )


def create_app() -> FastAPI:
    app = FastAPI(title="PCAP Threat Hunting Workbench", docs_url=None, redoc_url=None, lifespan=_lifespan)
    launch_token = os.environ.get("PCAP_HUNTER_UI_TOKEN") or None
    generated_token = None
    if launch_token is None and os.environ.get("PCAP_HUNTER_UI_AUTH", "").lower() == "token":
        generated_token = secrets.token_urlsafe(32)
        launch_token = generated_token
    app.state.generated_ui_token = generated_token
    app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=3)
    app.add_middleware(LocalWorkbenchMiddleware, launch_token=launch_token)
    app.include_router(local_agent_router)
    app.include_router(process_pair_router)
    app.include_router(lineage_router)

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/ui/bootstrap", response_model=UiBootstrapResponse, response_model_exclude_unset=True)
    def bootstrap(analysis_id: str | None = None) -> dict[str, Any]:
        payload = build_workbench_state(get_repo(), analysis_id=analysis_id)
        payload["upload_limits"] = {
            "maxFiles": MAX_CAPTURE_FILES,
            "maxFileBytes": get_settings().max_pcap_bytes,
            "maxTotalBytes": MAX_CAPTURE_TOTAL_BYTES,
        }
        return payload

    @app.get("/api/ui/cases/{case_id}", response_model=UiCaseDetail)
    def case_detail(case_id: str) -> dict[str, Any]:
        case = get_repo().get_case(case_id)
        if case is None:
            raise HTTPException(status_code=404, detail="case_not_found")
        return ui_case_times(case_payload(case))

    @app.get(
        "/api/ui/analyses/{analysis_id}/findings",
        response_model=UiWorkbenchFindingsResponse,
        response_model_exclude_unset=True,
    )
    def analysis_findings(
        analysis_id: str, suppressed: bool | None = None, include_processes: bool = False
    ) -> dict[str, Any]:
        return finding_payload(get_repo(), analysis_id, suppressed, include_processes=include_processes)

    @app.post(
        "/api/ui/analyses/{analysis_id}/findings/{finding_id}/suppress",
        status_code=201,
        response_model=UiSuppressionCreated,
    )
    def suppress_analysis_finding(analysis_id: str, finding_id: str, body: SuppressionRequest) -> dict[str, Any]:
        return create_suppression(get_repo(), analysis_id, finding_id, body, "local analyst")

    @app.get("/api/ui/cases/{case_id}/report.pdf")
    def case_report_pdf(case_id: str, analysis_id: str | None = None) -> FileResponse:
        return build_case_report_response(case_id, get_repo(), analysis_id)

    @app.get("/api/ui/cases/{case_id}/report.html", response_class=HTMLResponse)
    def case_report_html(case_id: str, analysis_id: str | None = None) -> HTMLResponse:
        # LocalWorkbenchMiddleware gives this document its own sandboxed, script-free policy.
        return build_case_report_html(case_id, get_repo(), analysis_id)

    @app.get("/api/ui/geo/continents", response_model=UiItemsResponse)
    def geo_continents() -> dict[str, Any]:
        return {"items": get_continents()}

    @app.get("/api/ui/geo/countries", response_model=UiItemsResponse)
    def geo_countries(continent: str) -> dict[str, Any]:
        return {"items": get_countries(continent)}

    @app.get("/api/ui/geo/cities", response_model=UiItemsResponse)
    def geo_cities(country: str) -> dict[str, Any]:
        return {"items": get_cities(country)}

    @app.get("/api/ui/geo/location", response_model=UiGeoLocation)
    def geo_location(country: str, city: str) -> dict[str, Any]:
        latitude, longitude = get_location_details(city, country)
        if latitude == 0.0 and longitude == 0.0:
            raise HTTPException(status_code=404, detail="location_not_found")
        return {"latitude": latitude, "longitude": longitude}

    @app.get("/api/ui/whois", response_model=UiWhoisResponse)
    def whois_lookup(target: str) -> dict[str, Any]:
        normalized = target.strip().rstrip(".").lower()
        try:
            parsed_ip = ipaddress.ip_address(normalized)
        except ValueError:
            parsed_ip = None
        if parsed_ip is not None and not is_public_ipv4(normalized):
            raise HTTPException(status_code=422, detail="Enter a public IP address or valid domain name.")
        if parsed_ip is None and normalized.replace(".", "").isdigit():
            raise HTTPException(status_code=422, detail="Enter a public IP address or valid domain name.")
        kind = "IP" if parsed_ip is not None else "Domain"
        if kind == "Domain" and not _validate_domain(normalized):
            raise HTTPException(status_code=422, detail="Enter a public IP address or valid domain name.")

        try:
            require_intel_egress(read_trusted_egress_policy(get_config_manager), "WHOIS/RDAP lookups")
        except EgressDenied as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        info = get_whois_info(normalized)
        if isinstance(info, str):
            raise HTTPException(status_code=502, detail=info)
        if isinstance(info, dict) and info.get("error"):
            raise HTTPException(status_code=422, detail=str(info["error"]))
        try:
            record = dict(info)
        except (TypeError, ValueError):
            record = {"raw": getattr(info, "text", str(info))}
        return {"target": normalized, "kind": kind, "record": _bounded_whois_record(record)}

    @app.post("/api/ui/cases", status_code=201, response_model=UiIdResponse)
    async def create_case_record(request: Request) -> dict[str, Any]:
        payload = await _json_object(request, detail="case_object_required")
        raw_tags = payload.get("tags")
        if raw_tags is None:
            raw_tags = []
        if not isinstance(raw_tags, list) or not all(isinstance(tag, (str, int, float)) for tag in raw_tags):
            raise HTTPException(status_code=422, detail="tags_must_be_a_list_of_text")
        for field in ("title", "description", "severity"):
            if payload.get(field) is not None and not isinstance(payload[field], str):
                raise HTTPException(status_code=422, detail=f"{field}_must_be_a_string")
        title = (payload.get("title") or "").strip()[:300] or "Untitled investigation"
        case = Case(
            id=_new_workbench_case_id(),
            title=title,
            description=payload.get("description") or "",
            status=CaseStatus.OPEN,
            severity=Severity.from_str(payload.get("severity") or "low"),
            tags=[str(tag).strip()[:100] for tag in raw_tags if str(tag).strip()][:20],
        )
        get_repo().create_case(case)
        return {"id": case.id}

    @app.post("/api/ui/cases/{case_id}/notes", response_model=UiNoteCreated)
    async def add_case_note(case_id: str, request: Request) -> dict[str, Any]:
        case = get_repo().get_case(case_id)
        if case is None:
            raise HTTPException(status_code=404, detail="case_not_found")
        payload = await _json_object(request, detail="note_object_required")
        if payload.get("content") is not None and not isinstance(payload["content"], str):
            raise HTTPException(status_code=422, detail="note_must_be_a_string")
        content = (payload.get("content") or "").strip()
        if not content:
            raise HTTPException(status_code=422, detail="note_required")
        note_id = get_repo().add_note(case_id, content)
        return {"id": note_id, "content": content}

    @app.post(
        "/api/ui/uploads",
        status_code=202,
        response_model=UiSubmitResponse,
        openapi_extra={"requestBody": _UI_UPLOAD_REQUEST_BODY},
    )
    async def upload_pcaps(
        request: Request,
        include_llm: bool = True,
        egress_policy: EgressPolicy | None = None,
    ) -> dict[str, Any]:
        case_id = _new_workbench_case_id()
        settings = get_settings()

        def destination(index: int, filename: str) -> pathlib.Path:
            suffix = pathlib.Path(filename or "capture.pcap").suffix.lower()
            suffix = suffix if suffix in {".pcap", ".pcapng"} else ".pcap"
            return _uploads_dir() / f"{case_id}_{index + 1}{suffix}"

        try:
            files, _ = await stream_capture_multipart(
                request,
                field_name="files",
                destination=destination,
                max_files=MAX_CAPTURE_FILES,
                max_file_bytes=settings.max_pcap_bytes,
                max_total_bytes=min(MAX_CAPTURE_TOTAL_BYTES, MAX_CAPTURE_FILES * settings.max_pcap_bytes),
            )
        except FileExistsError as exc:
            raise HTTPException(409, "submission_id_conflict") from exc
        paths = [upload.path for upload in files]
        try:
            names = [upload.filename for upload in files]
            return _submit_batch(_create_batch_case(names, case_id=case_id), paths, names, include_llm, egress_policy)
        except BaseException:
            for path in paths:
                path.unlink(missing_ok=True)
            raise

    @app.post("/api/ui/paths", status_code=202, response_model=UiSubmitResponse)
    async def submit_capture_paths(request: Request) -> dict[str, Any]:
        payload = await _json_object(request, detail="at_least_one_capture_path_required")
        raw_paths = payload.get("paths")
        if not isinstance(raw_paths, list) or not raw_paths:
            raise HTTPException(status_code=422, detail="at_least_one_capture_path_required")
        if len(raw_paths) > 50:
            raise HTTPException(status_code=422, detail="maximum_50_captures")
        if not all(isinstance(value, str) for value in raw_paths):
            raise HTTPException(status_code=422, detail="capture_paths_must_be_strings")
        paths = [_allowed_capture_path(value.strip()) for value in raw_paths]
        include_llm = payload.get("include_llm", True)
        if not isinstance(include_llm, bool):
            raise HTTPException(422, "include_llm_must_be_a_boolean")
        try:
            policy_override = EgressPolicy(payload["egress_policy"]) if "egress_policy" in payload else None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="invalid_egress_policy") from exc
        names = [path.name for path in paths]
        return _submit_batch(
            _create_batch_case(names, path_submission=True), paths, names, include_llm, policy_override
        )

    @app.get("/api/ui/jobs", response_model=UiJobsResponse)
    def list_ui_jobs() -> dict[str, Any]:
        """Job list only, in the same shape as the bootstrap payload's ``jobs``.

        Lets the client poll run progress without rebuilding the whole
        workbench state (dashboard, cases, config) on every tick.
        """
        return {"jobs": serialize_jobs(get_repo())}

    @app.get("/api/ui/settings", response_model=UiSettingsResponse, response_model_exclude_unset=True)
    def get_ui_settings() -> dict[str, Any]:
        return public_config()

    @app.put(
        "/api/ui/settings",
        response_model=UiSettingsSaved,
        response_model_exclude_unset=True,
        responses={422: {"model": UiSettingsError}},
    )
    async def save_ui_settings(request: Request) -> dict[str, Any] | JSONResponse:
        try:
            payload = await _json_object(request, detail="settings_object_required")
        except HTTPException as exc:
            if exc.status_code != 422:
                raise
            return JSONResponse(
                UiSettingsError.model_validate(
                    {
                        "detail": str(exc.detail),
                        "errors": [{"field": "body", "message": "must be a JSON object"}],
                    }
                ).model_dump(),
                status_code=422,
            )

        def _save() -> tuple[dict[str, str], list[str]]:
            manager = get_config_manager()
            file_lock = getattr(manager, "_lock", None)
            # One critical section for load -> validate -> merge -> save, so two
            # concurrent saves cannot interleave and drop each other's fields.
            with _SETTINGS_LOCK, file_lock if hasattr(file_lock, "__enter__") else nullcontext():
                current = manager.load()
                before = dict(current)
                # Only keys the user had already set, plus fields this request
                # actually changes. Echoing the displayed defaults must not make
                # those defaults explicit or they would hide environment overrides.
                explicit = set(manager.explicit_keys())
                errors, cleared = _apply_settings_update(current, payload)
                if not errors:
                    changed = {
                        key
                        for key in CONFIG_KEYS
                        if key in current
                        and (current.get(key) != before.get(key) or type(current.get(key)) is not type(before.get(key)))
                    }
                    manager.save(
                        {key: value for key, value in current.items() if key in CONFIG_KEYS},
                        explicit=explicit | changed,
                    )
                return errors, cleared

        errors, cleared = await run_in_threadpool(_save)
        if errors:
            summary = "; ".join(f"{key} {message}" for key, message in sorted(errors.items()))
            return JSONResponse(
                UiSettingsError.model_validate(
                    {
                        "detail": f"Settings were not saved: {summary}.",
                        "errors": [{"field": key, "message": message} for key, message in sorted(errors.items())],
                    }
                ).model_dump(),
                status_code=422,
            )
        body: dict[str, Any] = {"saved": True}
        if cleared:
            body["cleared_keys"] = cleared
            body["notice"] = (
                "The provider API URL now points at a different host, so its stored API key was cleared. "
                "Enter the key for the new host and save again."
            )
        return body

    @app.post("/api/ui/llm/subscription-status", response_model=UiSubscriptionStatus)
    async def llm_subscription_status(request: Request) -> dict[str, Any]:
        """Report whether the provider's signed-in CLI is ready (booleans, version and a short message only)."""
        try:
            payload = await request.json()
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="llm_model_request_required") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="llm_model_request_required")
        provider = payload.get("provider")
        if not isinstance(provider, str) or provider not in CLI_FOR_PROVIDER:
            raise HTTPException(status_code=422, detail="unsupported_llm_provider")

        policy = read_trusted_egress_policy(get_config_manager)
        _enforce_llm_probe_egress(policy, provider, "", auth_mode=AUTH_SUBSCRIPTION)
        cli = CLI_FOR_PROVIDER[provider]
        info = await run_in_threadpool(subscription.status, cli)
        installed = bool(info.get("installed"))
        logged_in = bool(info.get("logged_in"))
        has_subscription = bool(info.get("subscription"))
        version = info.get("version")
        # Explicit allowlist: nothing else from the CLI/bridge payload (e.g. an account email) is returned.
        return {
            "provider": provider,
            "cli": cli,
            "cli_label": CLI_LABELS[cli],
            "installed": installed,
            "logged_in": logged_in,
            "subscription": has_subscription,
            "version": version if isinstance(version, str) else None,
            "transport": "bridge" if info.get("transport") == "bridge" else "local",
            "ready": subscription.is_ready(info),
            "message": str(info.get("detail") or "")[:500],
            "models": list(CLAUDE_MODEL_ALIASES) if provider == "anthropic" else [],
        }

    @app.post("/api/ui/llm/models", response_model=UiModelsResponse, responses={502: {"model": UiModelsResponse}})
    async def discover_llm_models(request: Request) -> dict[str, Any] | JSONResponse:
        """Fetch a provider's model list for the settings form.

        The client may supply unsaved values while editing settings.  They are
        used for this single request only and are never returned or persisted.
        """
        try:
            payload = await request.json()
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="llm_model_request_required") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="llm_model_request_required")

        raw_provider = payload.get("provider")
        if not isinstance(raw_provider, str) or raw_provider not in _LLM_PROVIDERS:
            raise HTTPException(status_code=422, detail="unsupported_llm_provider")
        provider = raw_provider
        policy = read_trusted_egress_policy(get_config_manager)
        if policy is EgressPolicy.OFFLINE:
            _enforce_llm_probe_egress(policy, provider, "")
        saved = get_config_manager().load()

        if provider == "lmstudio":
            base_url = _draft_value(payload, "base_url", saved.get("cfg_llm_endpoint"))
            api_key = _destination_key(
                payload,
                usable_stored_provider_key("cfg_openai_key", saved.get("cfg_openai_key")),
                base_url,
                str(saved.get("cfg_llm_endpoint") or ""),
            )
            if not base_url:
                raise HTTPException(status_code=422, detail="llm_base_url_required")
            base_url = _validated_model_base_url(base_url)
            if not api_key:
                # Environment key only for the deployment's own origin; otherwise keyless.
                environment_key = resolve_llm_api_key(provider, base_url, None)[0]
                api_key = "" if environment_key == LMSTUDIO_PLACEHOLDER_KEY else environment_key
        elif provider == "openai":
            base_url = _draft_value(payload, "base_url", saved.get("cfg_openai_base_url"))
            base_url = _validated_model_base_url(base_url or "https://api.openai.com/v1")
            api_key = _destination_key(
                payload,
                usable_stored_provider_key("cfg_openai_cloud_key", saved.get("cfg_openai_cloud_key")),
                base_url,
                str(saved.get("cfg_openai_base_url") or "https://api.openai.com/v1"),
            )
            if not api_key:
                # Environment key only for the deployment's own origin, exactly as the worker does.
                api_key = resolve_llm_api_key(provider, base_url, None)[0]
        else:
            # Anthropic's official SDK does not accept a user supplied base URL.
            base_url = ""
            api_key = _draft_value(
                payload,
                "api_key",
                usable_stored_provider_key("cfg_anthropic_key", saved.get("cfg_anthropic_key")),
            )
            api_key = resolve_llm_api_key(provider, base_url, api_key)[0]

        _enforce_llm_probe_egress(policy, provider, base_url)
        if provider != "lmstudio" and not api_key:
            raise HTTPException(status_code=422, detail=f"{provider}_api_key_required")

        try:
            models = _model_ids(
                await run_in_threadpool(
                    _discover_llm_models,
                    provider,
                    base_url=base_url,
                    api_key=api_key,
                )
            )
        except HTTPException:
            raise
        except Exception:
            # Provider SDK errors can include request URLs and authorization
            # details; do not expose or log them from this UI endpoint.
            logger.warning("Model discovery failed for LLM provider %s", provider)
            return JSONResponse(
                UiModelsResponse.model_validate(
                    {
                        "models": [],
                        "message": "Could not retrieve models. Check the provider settings and try again.",
                    }
                ).model_dump(),
                status_code=502,
            )

        label = _LLM_PROVIDER_LABELS[provider]
        message = f"{label} returned {len(models)} model{'s' if len(models) != 1 else ''}."
        if not models:
            message = f"{label} returned no models."
        return {"models": models, "message": message}

    @app.get("/{asset_path:path}")
    def frontend(asset_path: str, request: Request) -> Response:
        if asset_path.startswith("/"):
            return _collapse_leading_slashes(asset_path, request)
        candidate = (STATIC_DIR / asset_path).resolve()
        try:
            candidate.relative_to(STATIC_DIR.resolve())
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="not_found") from exc
        if asset_path and candidate.is_file():
            return FileResponse(candidate)
        index = STATIC_DIR / "index.html"
        if not index.is_file():
            raise HTTPException(status_code=503, detail="frontend_not_built")
        return FileResponse(index)

    return app


def _collapse_leading_slashes(asset_path: str, request: Request) -> RedirectResponse:
    """Send ``//cases`` to ``/cases`` so the client's route table can take over.

    Only the leading separators change. The rest of the path is echoed as the
    browser sent it, so an encoded slash inside a segment stays encoded
    (``//settings%2Fllm`` becomes ``/settings%2Fllm``, not ``/settings/llm``).
    Anything outside the RFC 3986 path characters is percent-encoded, so the
    target is always a path on this origin: one leading slash, never followed
    by a slash or a backslash that would turn it into another host
    (``//evil.example`` becomes ``/evil.example``).

    The query is kept as sent, minus the launch token the middleware removes in
    token mode, so privacy view and the other parameters survive the hop.
    """
    raw_path = request.scope.get("raw_path")
    if isinstance(raw_path, bytes):
        rest = quote(_LEADING_SEPARATORS.sub(b"", raw_path), safe=_LOCATION_RAW_PATH_SAFE)
    else:
        # ASGI makes raw_path optional; without it only the decoded path is known.
        rest = quote(asset_path.lstrip("/"), safe=_LOCATION_PATH_SAFE)
    location = "/" + rest
    query = query_without_token(request)
    if query:
        location = f"{location}?{quote(query, safe=_LOCATION_QUERY_SAFE)}"
    return RedirectResponse(location, status_code=307)
