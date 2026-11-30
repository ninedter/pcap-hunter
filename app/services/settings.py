"""Resolve one analysis run's effective, source-independent settings."""

from __future__ import annotations

import hashlib
import json
import logging
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from app import config as C
from app.detectors.profiles import load_detection_profile
from app.pipeline.runner import PipelineOptions, resolve_packet_limit
from app.security.egress import EgressKind, EgressPolicy, allows
from app.utils.config_manager import ConfigManager, usable_stored_provider_key

logger = logging.getLogger(__name__)
_OPENAI_BASE_URL = "https://api.openai.com/v1"
_ANTHROPIC_BASE_URL = "https://api.anthropic.com"
_KEY_WITHHELD_WARNING = "llm_env_key_withheld_base_url_changed"
_ORDER = {"offline": 0, "intel-only": 1, "full": 2}


@dataclass(frozen=True)
class CasePolicy:
    """Maximum egress permitted for a case, independent of a submitted job."""

    egress_policy: EgressPolicy | str


@dataclass(frozen=True)
class LlmRunSettings:
    provider: Literal["lmstudio", "openai", "anthropic"]
    endpoint: str
    model: str
    language: str
    context_window: int
    unlimited_context: bool
    auth_mode: Literal["api_key", "subscription"]
    api_key: str | None


def _pick(
    explicit: Mapping[str, object],
    saved: Mapping[str, object],
    environ: Mapping[str, str],
    name: str,
    saved_name: str,
    env_name: str | None,
    default: object,
) -> object:
    """Use key presence (including false, zero and blank) instead of truthiness."""
    if name in explicit and explicit[name] is not None:
        return explicit[name]
    if saved_name in saved and saved[saved_name] is not None:
        return saved[saved_name]
    if env_name is not None and env_name in environ:
        return environ[env_name]
    return default


def _boolean(value: object, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes", "on"}:
            return True
        if normalized in {"false", "0", "no", "off"}:
            return False
    raise ValueError(f"{name} must be a boolean")


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc


def _nonnegative_int(value: object, name: str) -> int:
    parsed = _integer(value, name)
    if parsed < 0:
        raise ValueError(f"{name} must be nonnegative")
    return parsed


def _endpoint(value: object, *, allow_blank: bool) -> str:
    text = str(value or "").strip()
    if not text and allow_blank:
        return ""
    try:
        parsed = urlsplit(text)
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("LLM endpoint must be a plain http(s) URL") from exc
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or any(ord(char) < 32 or ord(char) == 127 for char in text)
    ):
        raise ValueError("LLM endpoint must be a plain http(s) URL")
    return text


def _origin(value: str) -> tuple[str, str, int]:
    parsed = urlsplit(_endpoint(value, allow_blank=False))
    return (
        parsed.scheme.lower(),
        str(parsed.hostname).lower().rstrip("."),
        parsed.port or {"http": 80, "https": 443}[parsed.scheme.lower()],
    )


def endpoint_identity(value: str) -> dict[str, str | int]:
    """Identify an endpoint including its path without serializing path secrets."""
    scheme, host, port = _origin(value)
    path = urlsplit(value).path
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "path_sha256": hashlib.sha256(path.encode("utf-8")).hexdigest(),
    }


def _case_ceiling(policy: CasePolicy | EgressPolicy | str | Mapping[str, object] | None) -> EgressPolicy | None:
    if policy is None:
        return None
    if isinstance(policy, CasePolicy):
        value = policy.egress_policy
    elif isinstance(policy, Mapping):
        value = policy.get("egress_policy")
    else:
        value = policy
    return EgressPolicy(value) if value is not None else None


def read_trusted_egress_policy(
    get_manager: Callable[[], ConfigManager], *, default: EgressPolicy = EgressPolicy.OFFLINE
) -> EgressPolicy:
    """Read the current saved policy or deployment fallback, failing closed."""
    try:
        manager = get_manager()
        read_one = getattr(manager, "load_saved_value", None)
        if callable(read_one):
            value = read_one("cfg_egress_policy")
        elif callable(read_saved := getattr(manager, "load_saved", None)):
            value = (read_saved() or {}).get("cfg_egress_policy")
        else:
            value = manager.load().get("cfg_egress_policy") if "cfg_egress_policy" in manager.explicit_keys() else None
    except Exception:
        logger.warning("trusted_egress_config_unreadable: blocking outbound requests")
        return EgressPolicy.OFFLINE
    if value is None:
        value = os.environ.get("PCAP_HUNTER_EGRESS_POLICY")
    try:
        return default if value is None else EgressPolicy(value)
    except ValueError:
        logger.warning("Invalid trusted egress policy; blocking outbound requests")
        return EgressPolicy.OFFLINE


@dataclass(frozen=True)
class RunSettings:
    """Complete effective settings; secrets stay only in this trusted object."""

    options: PipelineOptions
    egress_policy: Literal["offline", "intel-only", "full"]
    osint_keys: Mapping[str, str]
    osint_cache_enabled: bool
    yara_rules_dir: Path | None
    llm: LlmRunSettings
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def resolve(
        cls,
        *,
        explicit: Mapping[str, object],
        saved: Mapping[str, object],
        environ: Mapping[str, str],
        policy: CasePolicy | EgressPolicy | str | Mapping[str, object] | None = None,
    ) -> RunSettings:
        """Resolve per-job, user, environment and built-in values in that order.

        ``saved`` must contain only explicitly saved user values, such as
        ``ConfigManager.load_saved()``. Merged defaults hide environment values.
        """

        def pick(name: str, saved_name: str, env_name: str | None, default: object) -> object:
            return _pick(explicit, saved, environ, name, saved_name, env_name, default)

        explicit_osint = explicit.get("osint_enabled")
        policy_value = pick("egress_policy", "cfg_egress_policy", "PCAP_HUNTER_EGRESS_POLICY", None)
        if policy_value is None:
            policy_value = "intel-only" if explicit_osint is True else "offline"
        selected_policy = EgressPolicy(policy_value)
        ceiling = _case_ceiling(policy)
        if ceiling is not None and _ORDER[selected_policy.value] > _ORDER[ceiling.value]:
            selected_policy = ceiling

        osint_enabled = _boolean(
            pick("osint_enabled", "cfg_osint_enabled", "PCAP_HUNTER_OSINT_ENABLED", True), "osint_enabled"
        )
        options = PipelineOptions(
            osint_enabled=osint_enabled and allows(selected_policy, EgressKind.OSINT),
            llm_enabled=_boolean(
                pick("llm_enabled", "cfg_llm_enabled", "PCAP_HUNTER_LLM_ENABLED", True), "llm_enabled"
            ),
            egress_policy=selected_policy,
            do_pyshark=_boolean(pick("do_pyshark", "cfg_do_pyshark", None, True), "do_pyshark"),
            do_zeek=_boolean(pick("do_zeek", "cfg_do_zeek", None, True), "do_zeek"),
            do_carve=_boolean(pick("do_carve", "cfg_do_carve", None, True), "do_carve"),
            do_yara=_boolean(pick("do_yara", "cfg_do_yara", None, True), "do_yara"),
            pre_count=_boolean(pick("pre_count", "cfg_pre_count", None, C.PRECNT_DEFAULT), "pre_count"),
            pyshark_packet_limit=resolve_packet_limit(
                _integer(
                    pick(
                        "pyshark_packet_limit",
                        "cfg_pyshark_limit",
                        "PCAP_HUNTER_PYSHARK_LIMIT",
                        C.DEFAULT_PYSHARK_LIMIT,
                    ),
                    "pyshark_packet_limit",
                )
            ),
            osint_top_n=_nonnegative_int(
                pick("osint_top_n", "cfg_osint_top_ips", "PCAP_HUNTER_OSINT_TOP_IPS", C.OSINT_TOP_IPS_DEFAULT),
                "osint_top_n",
            ),
            detection_profile=load_detection_profile(
                str(pick("detection_profile", "cfg_detection_profile", "PCAP_HUNTER_DETECTION_PROFILE", "default"))
            ).name,
        )

        # Disabled LLM work must not fail an offline detector run because an
        # unrelated saved cloud configuration is stale or malformed.
        llm_explicit = explicit if options.llm_enabled else {}
        llm_saved = saved if options.llm_enabled else {}
        llm_environ = environ if options.llm_enabled else {}

        def llm_pick(name: str, saved_name: str, env_name: str | None, default: object) -> object:
            return _pick(llm_explicit, llm_saved, llm_environ, name, saved_name, env_name, default)

        provider = str(llm_pick("llm_provider", "cfg_llm_provider", "LLM_PROVIDER", C.LLM_PROVIDER_DEFAULT))
        if provider not in {"lmstudio", "openai", "anthropic"}:
            raise ValueError("Unknown LLM provider")
        mode = str(llm_pick("llm_auth_mode", f"cfg_{provider}_auth_mode", None, "api_key"))
        if mode not in {"api_key", "subscription"} or (provider == "lmstudio" and mode != "api_key"):
            raise ValueError("Invalid LLM authentication mode for provider")

        warnings: list[str] = []
        if mode == "subscription":
            if "llm_endpoint" in llm_explicit and llm_explicit["llm_endpoint"] not in {None, ""}:
                raise ValueError("Subscription mode cannot use an API endpoint")
            endpoint = ""
            model = str(llm_pick("llm_model", f"cfg_{provider}_subscription_model", None, ""))
            from app.llm.subscription_cli import SubscriptionCliError, validate_model

            try:
                model = validate_model(model)
            except SubscriptionCliError as exc:
                raise ValueError("Invalid subscription model") from exc
            api_key = None
        else:
            if provider == "openai":
                env_default = llm_environ.get("OPENAI_BASE_URL") or _OPENAI_BASE_URL
                configured_endpoint = _endpoint(
                    llm_pick("llm_endpoint", "cfg_openai_base_url", "OPENAI_BASE_URL", ""), allow_blank=True
                )
                endpoint = _endpoint(configured_endpoint or env_default, allow_blank=False)
                binding_endpoint = endpoint
                key_name, key_env = "cfg_openai_cloud_key", "OPENAI_API_KEY"
                model = str(llm_pick("llm_model", "cfg_openai_model", "OPENAI_MODEL", C.OPENAI_MODEL_DEFAULT))
            elif provider == "anthropic":
                if "llm_endpoint" in llm_explicit and llm_explicit["llm_endpoint"] not in {None, ""}:
                    raise ValueError("Anthropic does not accept a custom API endpoint")
                env_default = _endpoint(llm_environ.get("ANTHROPIC_BASE_URL") or _ANTHROPIC_BASE_URL, allow_blank=False)
                endpoint = env_default
                binding_endpoint = endpoint
                key_name, key_env = "cfg_anthropic_key", "ANTHROPIC_API_KEY"
                model = str(llm_pick("llm_model", "cfg_anthropic_model", "ANTHROPIC_MODEL", C.ANTHROPIC_MODEL_DEFAULT))
            else:
                env_default = llm_environ.get("LMSTUDIO_BASE_URL") or llm_environ.get("LM_BASE_URL") or C.LM_BASE_URL
                configured_endpoint = _endpoint(
                    llm_pick("llm_endpoint", "cfg_llm_endpoint", "LMSTUDIO_BASE_URL", env_default), allow_blank=True
                )
                endpoint = _endpoint(configured_endpoint or env_default, allow_blank=False)
                binding_endpoint = endpoint
                key_name, key_env = "cfg_openai_key", "LMSTUDIO_API_KEY"
                model = str(llm_pick("llm_model", "cfg_llm_model", "LMSTUDIO_MODEL", C.LM_MODEL))
            if not model.strip():
                raise ValueError("LLM model must not be blank in API-key mode")

            stored = usable_stored_provider_key(key_name, llm_saved.get(key_name))
            if stored and provider != "anthropic":
                saved_url_key = "cfg_openai_base_url" if provider == "openai" else "cfg_llm_endpoint"
                saved_endpoint = str(llm_saved.get(saved_url_key) or env_default)
                if _origin(saved_endpoint) != _origin(binding_endpoint):
                    stored = ""
                    warnings.append(_KEY_WITHHELD_WARNING)
            environment_key = str(llm_environ.get(key_env) or "").strip()
            if provider == "lmstudio" and environment_key == "lm-studio":
                environment_key = ""
            if stored:
                api_key = stored
            elif environment_key and (provider == "anthropic" or _origin(binding_endpoint) == _origin(env_default)):
                api_key = environment_key
            else:
                api_key = None
                if environment_key:
                    warnings.append(_KEY_WITHHELD_WARNING)

        language = str(llm_pick("llm_language", "cfg_llm_language", "LMSTUDIO_LANGUAGE", C.LM_LANGUAGE))
        context = _nonnegative_int(
            llm_pick(
                "llm_context_window", "cfg_llm_context_window", "LLM_CONTEXT_WINDOW", C.LLM_CONTEXT_WINDOW_DEFAULT
            ),
            "llm_context_window",
        )
        context = min(C.LLM_CONTEXT_WINDOW_MAX, max(C.LLM_CONTEXT_WINDOW_MIN, context))
        llm = LlmRunSettings(
            provider=provider,
            endpoint=endpoint,
            model=model,
            language=language,
            context_window=context,
            unlimited_context=_boolean(
                llm_pick("llm_unlimited_context", "cfg_llm_unlimited_context", "LLM_UNLIMITED_CONTEXT", False),
                "llm_unlimited_context",
            ),
            auth_mode=mode,
            api_key=api_key,
        )

        key_names = {
            "OTX_KEY": "cfg_otx_key",
            "VT_KEY": "cfg_vt_key",
            "ABUSEIPDB_KEY": "cfg_abuseipdb_key",
            "GREYNOISE_KEY": "cfg_greynoise_key",
            "SHODAN_KEY": "cfg_shodan_key",
        }
        osint_keys: dict[str, str] = {}
        for env_key, config_key in key_names.items():
            if config_key in saved:
                chosen = usable_stored_provider_key(config_key, saved[config_key])
                if not chosen:
                    chosen = str(environ.get(env_key) or "").strip()
            else:
                chosen = str(environ.get(env_key) or "").strip()
            if chosen:
                osint_keys[env_key] = chosen

        raw_rules = pick("yara_rules_dir", "cfg_yara_rules_dir", None, "")
        rules = Path(str(raw_rules)).expanduser().resolve() if raw_rules else None
        return cls(
            options=options,
            egress_policy=selected_policy.value,
            osint_keys=osint_keys,
            osint_cache_enabled=_boolean(
                pick("osint_cache_enabled", "cfg_osint_cache_enabled", None, False), "osint_cache_enabled"
            ),
            yara_rules_dir=rules,
            llm=llm,
            warnings=tuple(dict.fromkeys(warnings)),
        )


def run_profile(
    settings: RunSettings, *, tool_versions: Mapping[str, str], rules_sha256: str | None
) -> dict[str, object]:
    """Return a canonical, secret-free profile with a reproducible SHA-256 digest."""
    options = settings.options
    profile: dict[str, object] = {
        "schema_version": 1,
        "pyshark_packet_limit": resolve_packet_limit(options.pyshark_packet_limit),
        "osint_top_n": options.osint_top_n,
        "osint_enabled": options.osint_enabled,
        "osint_cache_enabled": settings.osint_cache_enabled,
        "llm_enabled": options.llm_enabled,
        "do_pyshark": options.do_pyshark,
        "do_zeek": options.do_zeek,
        "do_carve": options.do_carve,
        "do_yara": options.do_yara,
        "pre_count": options.pre_count,
        "egress_policy": settings.egress_policy,
        "llm": {
            "provider": settings.llm.provider,
            "endpoint_identity": endpoint_identity(settings.llm.endpoint) if settings.llm.endpoint else None,
            "model": settings.llm.model,
            "language": settings.llm.language,
            "context_window": settings.llm.context_window,
            "unlimited_context": settings.llm.unlimited_context,
            "auth_mode": settings.llm.auth_mode,
        },
        "tool_versions": dict(sorted(tool_versions.items())),
        "rules_sha256": rules_sha256,
        "detection_profile_hash": load_detection_profile(options.detection_profile).sha256,
        "detection_profile": options.detection_profile,
        "coverage_limits": {
            "zeek_analysis_max_rows": C.ZEEK_ANALYSIS_MAX_ROWS,
            "zeek_display_rows": C.ZEEK_DISPLAY_ROWS,
            "osint_max_domains": C.OSINT_MAX_DOMAINS_DEFAULT,
            "max_flow_samples": C.MAX_FLOW_SAMPLES,
        },
        "warnings": list(settings.warnings),
    }
    canonical = json.dumps(profile, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    profile["profile_sha256"] = hashlib.sha256(canonical).hexdigest()
    return profile


def effective_option_snapshot(settings: RunSettings) -> dict[str, object]:
    """Secret-free enqueue options read by old workers and newer adapters."""
    options = settings.options
    return {
        "osint_enabled": options.osint_enabled,
        "llm_enabled": options.llm_enabled,
        "egress_policy": settings.egress_policy,
        "do_pyshark": options.do_pyshark,
        "do_zeek": options.do_zeek,
        "do_carve": options.do_carve,
        "do_yara": options.do_yara,
        "pre_count": options.pre_count,
        "pyshark_packet_limit": resolve_packet_limit(options.pyshark_packet_limit),
        "osint_top_n": options.osint_top_n,
        "detection_profile": options.detection_profile,
        "osint_cache_enabled": settings.osint_cache_enabled,
        "_llm_provider": settings.llm.provider,
        "_llm_model": settings.llm.model,
        "_llm_language": settings.llm.language,
        "_llm_context_window": settings.llm.context_window,
        "_llm_unlimited_context": settings.llm.unlimited_context,
        "_llm_auth_mode": settings.llm.auth_mode,
        "_llm_endpoint_origin": _origin(settings.llm.endpoint) if settings.llm.endpoint else None,
        "_llm_endpoint_identity": endpoint_identity(settings.llm.endpoint) if settings.llm.endpoint else None,
    }
