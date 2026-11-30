import logging
import os
import pathlib
import shutil

import streamlit as st

from app import config as C
from app.database.repository import CaseRepository
from app.detectors.profiles import load_detection_profile
from app.llm import providers as llm_providers
from app.llm.client import fetch_models
from app.pipeline.osint import (
    PROBE_RESULT_INVALID_KEY,
    PROBE_RESULT_OK,
    PROBE_RESULT_RATE_LIMITED,
    PROBE_RESULT_UNREACHABLE,
    probe_providers,
)
from app.pipeline.osint_cache import get_osint_cache
from app.security.egress import EgressDenied, require_intel_egress, require_llm_probe_egress
from app.services.paths import DataPaths
from app.services.settings import read_trusted_egress_policy
from app.utils import geo_data
from app.utils.config_manager import (
    MIN_PROVIDER_KEY_LENGTH,
    SENSITIVE_KEYS,
    _values_match,
    get_config_manager,
    usable_stored_provider_key,
)

logger = logging.getLogger(__name__)

_CONFIG_INITIALIZED_KEY = "_config_defaults_initialized"
_CONFIG_LOAD_RESULT_KEY = "_config_load_result"
_DETECTION_PROFILE_KEY = "cfg_detection_profile"
_PROFILE_FALLBACK_KEY = "_detection_profile_fallback"
# Session key -> value copied from the environment because nothing was saved.
_ENV_SEEDED_KEYS = "_env_seeded_keys"

# Maximum upload size: 2 GB
MAX_UPLOAD_SIZE_BYTES = 2 * 1024 * 1024 * 1024
MAX_UPLOAD_SIZE_LABEL = "2 GB"

# Keys to persist (mapping session_state key -> config file key)
PERSIST_KEYS = {
    "cfg_lm_base_url": "cfg_llm_endpoint",
    "cfg_lm_api_key": "cfg_openai_key",
    "cfg_lm_model": "cfg_llm_model",
    "cfg_lm_language": "cfg_llm_language",
    "cfg_llm_context_window": "cfg_llm_context_window",
    "cfg_llm_unlimited_context": "cfg_llm_unlimited_context",
    # Multi-provider LLM settings
    "cfg_llm_provider": "cfg_llm_provider",
    "cfg_openai_api_key": "cfg_openai_cloud_key",
    "cfg_openai_model": "cfg_openai_model",
    "cfg_openai_base_url": "cfg_openai_base_url",
    "cfg_anthropic_api_key": "cfg_anthropic_key",
    "cfg_anthropic_model": "cfg_anthropic_model",
    "cfg_otx": "cfg_otx_key",
    "cfg_vt": "cfg_vt_key",
    "cfg_abuseipdb": "cfg_abuseipdb_key",
    "cfg_greynoise": "cfg_greynoise_key",
    "cfg_shodan": "cfg_shodan_key",
    "cfg_limit_packets": "cfg_pyshark_limit",
    "cfg_osint_top_ips": "cfg_osint_top_ips",
    "cfg_osint_cache_enabled": "cfg_osint_cache_enabled",
    "cfg_zeek_bin": "cfg_zeek_bin",
    "cfg_tshark_bin": "cfg_tshark_bin",
    "cfg_yara_rules_dir": "cfg_yara_rules_dir",
    "cfg_home_lat": "cfg_home_lat",
    "cfg_home_lon": "cfg_home_lon",
    "cfg_home_continent": "cfg_home_continent",
    "cfg_home_country": "cfg_home_country",
    "cfg_home_city": "cfg_home_city",
}


def _saved_or_env(saved_value, env_name: str, fallback, *, explicit: bool):
    """Pick a saved value, otherwise an environment value, otherwise the fallback.

    Returns:
        ``(value, from_env)``. ``from_env`` is true only when the environment
        variable itself supplied the value. An explicit empty save blocks that.
    """
    if explicit or saved_value:
        return saved_value, False
    if env_name in os.environ:
        return os.environ[env_name], True
    return fallback, False


def _usable_saved_secret(saved_config: dict, explicit: set[str], cfg_key: str):
    """Stored secret for seeding, ignoring a legacy value shorter than 8 characters."""
    raw = saved_config.get(cfg_key)
    usable = usable_stored_provider_key(cfg_key, raw)
    text = raw.strip() if isinstance(raw, str) else ""
    short = bool(text) and len(text) < MIN_PROVIDER_KEY_LENGTH
    return usable, cfg_key in explicit and not short


def init_config_defaults():
    """Initialize config defaults, loading from persistent storage first.

    Session keys filled from the environment are recorded in
    ``st.session_state["_env_seeded_keys"]``. A later save leaves those values
    unpinned until the user changes them. A stored provider key shorter than
    ``MIN_PROVIDER_KEY_LENGTH`` is treated as unset, matching provider calls.
    """
    if st.session_state.get(_CONFIG_INITIALIZED_KEY):
        return

    cm = get_config_manager()
    saved_config = cm.load()
    explicit = set(cm.explicit_keys())
    st.session_state[_ENV_SEEDED_KEYS] = {}

    def seed(ss_key: str, cfg_key: str, env_name: str, fallback, *, secret: bool = False) -> None:
        if secret:
            saved_value, is_explicit = _usable_saved_secret(saved_config, explicit, cfg_key)
        else:
            saved_value, is_explicit = saved_config.get(cfg_key), cfg_key in explicit
        value, from_env = _saved_or_env(saved_value, env_name, fallback, explicit=is_explicit)
        _ss_default(ss_key, value, from_env=from_env)

    # LLM settings (check saved config first, then env, then defaults)
    seed("cfg_lm_base_url", "cfg_llm_endpoint", "LMSTUDIO_BASE_URL", C.LM_BASE_URL)
    seed("cfg_lm_api_key", "cfg_openai_key", "LMSTUDIO_API_KEY", C.LM_API_KEY, secret=True)
    seed("cfg_lm_model", "cfg_llm_model", "LMSTUDIO_MODEL", C.LM_MODEL)
    seed("cfg_lm_language", "cfg_llm_language", "LMSTUDIO_LANGUAGE", C.LM_LANGUAGE)
    raw_window, window_from_env = _saved_or_env(
        saved_config.get("cfg_llm_context_window"),
        "LLM_CONTEXT_WINDOW",
        C.LLM_CONTEXT_WINDOW_DEFAULT,
        explicit="cfg_llm_context_window" in explicit,
    )
    try:
        context_window = int(raw_window)
    except (TypeError, ValueError):
        context_window = C.LLM_CONTEXT_WINDOW_DEFAULT
        window_from_env = False
    _ss_default(
        "cfg_llm_context_window",
        min(C.LLM_CONTEXT_WINDOW_MAX, max(C.LLM_CONTEXT_WINDOW_MIN, context_window)),
        from_env=window_from_env,
    )
    unlimited_context = saved_config.get("cfg_llm_unlimited_context", False)
    if isinstance(unlimited_context, str):
        unlimited_context = unlimited_context.strip().lower() in {"1", "true", "yes", "on"}
    _ss_default("cfg_llm_unlimited_context", bool(unlimited_context))

    # Multi-provider LLM settings (saved config → env → defaults)
    seed("cfg_llm_provider", "cfg_llm_provider", "LLM_PROVIDER", C.LLM_PROVIDER_DEFAULT)
    seed("cfg_openai_api_key", "cfg_openai_cloud_key", "OPENAI_API_KEY", "", secret=True)
    seed("cfg_openai_model", "cfg_openai_model", "OPENAI_MODEL", C.OPENAI_MODEL_DEFAULT)
    seed("cfg_openai_base_url", "cfg_openai_base_url", "OPENAI_BASE_URL", "")
    seed("cfg_anthropic_api_key", "cfg_anthropic_key", "ANTHROPIC_API_KEY", "", secret=True)
    seed("cfg_anthropic_model", "cfg_anthropic_model", "ANTHROPIC_MODEL", C.ANTHROPIC_MODEL_DEFAULT)

    # OSINT keys
    seed("cfg_otx", "cfg_otx_key", "OTX_KEY", C.OTX_KEY, secret=True)
    seed("cfg_vt", "cfg_vt_key", "VT_KEY", C.VT_KEY, secret=True)
    seed("cfg_abuseipdb", "cfg_abuseipdb_key", "ABUSEIPDB_KEY", C.ABUSEIPDB_KEY, secret=True)
    seed("cfg_greynoise", "cfg_greynoise_key", "GREYNOISE_KEY", C.GREYNOISE_KEY, secret=True)
    seed("cfg_shodan", "cfg_shodan_key", "SHODAN_KEY", C.SHODAN_KEY, secret=True)

    # Analysis settings
    _ss_default("cfg_limit_packets", saved_config.get("cfg_pyshark_limit", C.DEFAULT_PYSHARK_LIMIT))
    _ss_default("cfg_do_pyshark", True)
    _ss_default("cfg_do_zeek", True)
    _ss_default("cfg_do_carve", True)
    _ss_default("cfg_do_yara", True)
    _ss_default("cfg_pre_count", C.PRECNT_DEFAULT)
    _ss_default("cfg_osint_top_ips", saved_config.get("cfg_osint_top_ips", C.OSINT_TOP_IPS_DEFAULT))
    _ss_default("cfg_osint_cache_enabled", saved_config.get("cfg_osint_cache_enabled", False))
    if _DETECTION_PROFILE_KEY in explicit:
        _ss_default(_DETECTION_PROFILE_KEY, saved_config.get(_DETECTION_PROFILE_KEY))

    # Binary paths
    _ss_default("cfg_zeek_bin", saved_config.get("cfg_zeek_bin") or "")
    _ss_default("cfg_tshark_bin", saved_config.get("cfg_tshark_bin") or "")

    # YARA rules directory
    _ss_default("cfg_yara_rules_dir", saved_config.get("cfg_yara_rules_dir") or "")

    # Map settings
    _ss_default("cfg_home_lat", saved_config.get("cfg_home_lat", 0.0))
    _ss_default("cfg_home_lon", saved_config.get("cfg_home_lon", 0.0))
    _ss_default("cfg_home_continent", saved_config.get("cfg_home_continent", ""))
    _ss_default("cfg_home_country", saved_config.get("cfg_home_country", ""))
    _ss_default("cfg_home_city", saved_config.get("cfg_home_city", ""))
    st.session_state[_CONFIG_INITIALIZED_KEY] = True


def _ss_default(key: str, value, *, from_env: bool = False) -> None:
    """Set a missing session key, and remember when the value came from the environment."""
    if key in st.session_state:
        return
    st.session_state[key] = value
    if not from_env:
        return
    seeded = st.session_state.get(_ENV_SEEDED_KEYS)
    if not isinstance(seeded, dict):
        seeded = {}
        st.session_state[_ENV_SEEDED_KEYS] = seeded
    seeded[key] = value


def _matches_env_seed(cfg_key: str, value, seeded_value) -> bool:
    """True when the session value is still the one init copied from the environment."""
    if cfg_key in SENSITIVE_KEYS and isinstance(value, str) and isinstance(seeded_value, str):
        return value.strip() == seeded_value.strip()
    return _values_match(value, seeded_value)


def save_config() -> bool:
    """Save current session config to persistent storage.

    Keys copied from the environment at init are left out of the file, and out
    of the explicit-key record, until the user changes them. Keys the user
    already set stay explicit. A provider API key shorter than
    ``MIN_PROVIDER_KEY_LENGTH`` is rejected and nothing is written; the
    message is left in ``st.session_state["_save_config_error"]``.
    """
    cm = get_config_manager()
    config_to_save = {}
    seeded = st.session_state.get(_ENV_SEEDED_KEYS)
    if not isinstance(seeded, dict):
        seeded = {}

    for ss_key, cfg_key in PERSIST_KEYS.items():
        value = st.session_state.get(ss_key)
        if value is None:
            continue
        if cfg_key in SENSITIVE_KEYS and isinstance(value, str):
            value = value.strip()
        if ss_key in seeded and _matches_env_seed(cfg_key, value, seeded[ss_key]):
            continue
        config_to_save[cfg_key] = value

    short = sorted(
        key
        for key, value in config_to_save.items()
        if key in SENSITIVE_KEYS and isinstance(value, str) and value and len(value) < MIN_PROVIDER_KEY_LENGTH
    )
    if short:
        st.session_state["_save_config_error"] = (
            f"API keys must be at least {MIN_PROVIDER_KEY_LENGTH} characters ({', '.join(short)})."
        )
        return False
    st.session_state.pop("_save_config_error", None)

    try:
        with cm._lock:
            # Reject an unreadable policy before a save can replace it with the environment fallback.
            cm.load_saved_value("cfg_egress_policy")
            loaded = cm.load()
            explicit = cm.explicit_keys()
            changed = {
                key
                for key, value in config_to_save.items()
                if key not in loaded or not _values_match(value, loaded.get(key))
            }
            # Keep settings managed elsewhere, including the saved detection profile.
            loaded.update(config_to_save)
            cm.save(loaded, explicit=explicit | changed)
        return True
    except Exception:
        return False


def load_config() -> bool:
    """Load config from persistent storage into session state."""
    cm = get_config_manager()
    try:
        saved_config = cm.load()
        detection_profile = None
        profile_fallback = False
        if _DETECTION_PROFILE_KEY in cm.explicit_keys():
            try:
                profile_name = cm.load_saved().get(_DETECTION_PROFILE_KEY)
                detection_profile = load_detection_profile(profile_name).name
            except (TypeError, ValueError):
                detection_profile = "default"
                profile_fallback = True

        for ss_key, cfg_key in PERSIST_KEYS.items():
            if cfg_key in saved_config and saved_config[cfg_key] is not None:
                value = saved_config[cfg_key]
                if cfg_key in SENSITIVE_KEYS:
                    value = usable_stored_provider_key(cfg_key, value)
                st.session_state[ss_key] = value
        st.session_state[_DETECTION_PROFILE_KEY] = detection_profile
        st.session_state[_PROFILE_FALLBACK_KEY] = profile_fallback
        st.session_state[_ENV_SEEDED_KEYS] = {}
        st.session_state[_CONFIG_INITIALIZED_KEY] = True
        return True
    except Exception:
        return False


def _load_config_from_button() -> None:
    st.session_state[_CONFIG_LOAD_RESULT_KEY] = load_config()


def _active_provider() -> str:
    """Return the currently selected LLM provider id, defaulting to LM Studio."""
    prov = st.session_state.get("cfg_llm_provider", C.LLM_PROVIDER_DEFAULT)
    return prov if prov in llm_providers.PROVIDERS else C.LLM_PROVIDER_DEFAULT


def _active_provider_credentials() -> tuple[str, str, str]:
    """Return ``(base_url, api_key, model)`` for the active provider from session state.

    OpenAI/Anthropic carry no LM Studio base_url; Anthropic ignores base_url entirely.
    """
    provider = _active_provider()
    if provider == llm_providers.PROVIDER_OPENAI:
        return (
            st.session_state.get("cfg_openai_base_url", "") or "",
            st.session_state.get("cfg_openai_api_key", "") or "",
            st.session_state.get("cfg_openai_model", C.OPENAI_MODEL_DEFAULT) or C.OPENAI_MODEL_DEFAULT,
        )
    if provider == llm_providers.PROVIDER_ANTHROPIC:
        return (
            "",
            st.session_state.get("cfg_anthropic_api_key", "") or "",
            st.session_state.get("cfg_anthropic_model", C.ANTHROPIC_MODEL_DEFAULT) or C.ANTHROPIC_MODEL_DEFAULT,
        )
    # LM Studio
    return (
        st.session_state.get("cfg_lm_base_url", "") or "",
        st.session_state.get("cfg_lm_api_key", "") or "",
        st.session_state.get("cfg_lm_model", "") or "",
    )


def _fetch_provider_models(provider: str) -> None:
    base_url, api_key, _ = _active_provider_credentials()
    local_compatible = provider == llm_providers.PROVIDER_LMSTUDIO
    if provider == llm_providers.PROVIDER_OPENAI and not base_url:
        base_url = "https://api.openai.com/v1"
    policy = read_trusted_egress_policy(get_config_manager)
    try:
        require_llm_probe_egress(policy, provider, base_url)
        with st.spinner("Fetching models..."):
            models = fetch_models(base_url, api_key, local_compatible=local_compatible, egress_policy=policy)
    except EgressDenied as exc:
        st.error(str(exc))
        return

    if models:
        st.session_state[f"available_models_{provider}"] = models
        st.success(f"Found {len(models)} models.")
    else:
        st.error("Could not fetch models. Check the endpoint and API key.")


def _render_llm_integration():
    """Render the provider selector and the active provider's fields."""
    st.markdown("#### LLM Integration")

    # Provider selector (horizontal). Maps display label ↔ provider id.
    provider_options = list(llm_providers.PROVIDERS)
    provider_captions = {
        llm_providers.PROVIDER_LMSTUDIO: "LM Studio (local)",
        llm_providers.PROVIDER_OPENAI: "OpenAI",
        llm_providers.PROVIDER_ANTHROPIC: "Anthropic",
    }
    current_provider = _active_provider()
    prov_idx = provider_options.index(current_provider)
    selected_provider = st.radio(
        "Provider",
        provider_options,
        index=prov_idx,
        horizontal=True,
        format_func=lambda p: provider_captions.get(p, p),
        key="widget_llm_provider",
    )
    st.session_state["cfg_llm_provider"] = selected_provider

    do_test = False

    # ---- Provider-specific fields (only the active provider's are shown) ----
    if selected_provider == llm_providers.PROVIDER_LMSTUDIO:
        st.caption(
            "Docker note: when LM Studio runs on this computer, "
            "`host.docker.internal` is the reliable container route. "
            "LAN/loopback addresses are automatically adapted in the Docker runtime."
        )
        c1, c2 = st.columns([2, 1])
        with c1:
            st.session_state["cfg_lm_base_url"] = st.text_input(
                "OpenAI-compatible base_url", value=st.session_state.get("cfg_lm_base_url")
            )
        with c2:
            st.session_state["cfg_lm_api_key"] = st.text_input("API Key", value=st.session_state.get("cfg_lm_api_key"))

        b1, b2, b3, _ = st.columns([1, 1, 1, 1])
        with b1:
            if st.button("Test Connection"):
                do_test = True
        with b2:
            do_fetch = st.button("Fetch Models")
        with b3:
            if st.button("Re-run Report"):
                st.session_state["trigger_llm_rerun"] = True
                st.success("Re-run triggered. Reloading...")
                st.rerun()

        if do_fetch:
            _fetch_provider_models(selected_provider)

        available = st.session_state.get("available_models_lmstudio", [])
        current_model = st.session_state.get("cfg_lm_model", "")
        if available:
            index = available.index(current_model) if current_model in available else 0
            st.session_state["cfg_lm_model"] = st.selectbox("Model name", available, index=index)
        else:
            st.session_state["cfg_lm_model"] = st.text_input("Model name", value=current_model)

    elif selected_provider == llm_providers.PROVIDER_OPENAI:
        c1, c2 = st.columns([2, 1], vertical_alignment="bottom")
        with c1:
            st.session_state["cfg_openai_api_key"] = st.text_input(
                "OpenAI API Key", type="password", value=st.session_state.get("cfg_openai_api_key", "")
            )
        with c2:
            if st.button("Test Connection"):
                do_test = True
        st.session_state["cfg_openai_base_url"] = st.text_input(
            "Base URL (optional — blank = api.openai.com)",
            value=st.session_state.get("cfg_openai_base_url", ""),
            placeholder="https://api.openai.com/v1",
        )
        if st.button("Fetch Models", key="openai_fetch_models"):
            _fetch_provider_models(selected_provider)

        available = st.session_state.get("available_models_openai", [])
        current_model = st.session_state.get("cfg_openai_model", C.OPENAI_MODEL_DEFAULT)
        if available:
            index = available.index(current_model) if current_model in available else 0
            st.session_state["cfg_openai_model"] = st.selectbox("Model", available, index=index)
        else:
            st.session_state["cfg_openai_model"] = st.text_input("Model", value=current_model)

    elif selected_provider == llm_providers.PROVIDER_ANTHROPIC:
        c1, c2 = st.columns([2, 1], vertical_alignment="bottom")
        with c1:
            st.session_state["cfg_anthropic_api_key"] = st.text_input(
                "Anthropic API Key", type="password", value=st.session_state.get("cfg_anthropic_api_key", "")
            )
        with c2:
            if st.button("Test Connection"):
                do_test = True
        anth_models = list(llm_providers.ANTHROPIC_MODELS)
        current_anth = st.session_state.get("cfg_anthropic_model", C.ANTHROPIC_MODEL_DEFAULT)
        anth_idx = anth_models.index(current_anth) if current_anth in anth_models else 0
        st.session_state["cfg_anthropic_model"] = st.selectbox("Model", anth_models, index=anth_idx)

    # ---- Shared Test Connection result ----
    if do_test:
        base_url, api_key, model = _active_provider_credentials()
        policy = read_trusted_egress_policy(get_config_manager)
        try:
            require_llm_probe_egress(policy, selected_provider, base_url)
        except EgressDenied as exc:
            ok, msg = False, str(exc)
        else:
            with st.spinner("Testing connection..."):
                ok, msg = llm_providers.probe_provider(
                    selected_provider, base_url=base_url, api_key=api_key, model=model, egress_policy=policy
                )
        if ok:
            st.success(f"✅ {msg}")
        else:
            st.error(f"❌ {msg}")

    # ---- Language Selection (shared across providers) ----
    current_lang = st.session_state.get("cfg_lm_language", "US English")
    languages = [
        "US English",
        "Traditional Chinese (zh-tw)",
        "Simplified Chinese (zh-cn)",
        "Japanese",
        "Korean",
        "Italian",
        "Spanish",
        "French",
        "German",
    ]

    def _update_lang():
        st.session_state["cfg_lm_language"] = st.session_state["widget_lm_language"]

    try:
        lang_idx = languages.index(current_lang)
    except ValueError:
        lang_idx = 0

    st.selectbox("Report Language", languages, index=lang_idx, key="widget_lm_language", on_change=_update_lang)

    _ss_default("cfg_llm_context_window", C.LLM_CONTEXT_WINDOW_DEFAULT)
    _ss_default("cfg_llm_unlimited_context", False)
    unlimited_context = bool(st.session_state.get("cfg_llm_unlimited_context", False))
    st.slider(
        "Model context window",
        min_value=C.LLM_CONTEXT_WINDOW_MIN,
        max_value=C.LLM_CONTEXT_WINDOW_MAX,
        step=C.LLM_CONTEXT_WINDOW_STEP,
        key="cfg_llm_context_window",
        disabled=unlimited_context,
        help="Set this to the context window configured for the selected model, including LM Studio's context length.",
    )
    st.checkbox(
        "No context window limit",
        key="cfg_llm_unlimited_context",
        help="Send all available sanitized analysis context in one request and ignore the context-window slider.",
    )
    unlimited_context = bool(st.session_state.get("cfg_llm_unlimited_context", False))
    context_window = int(st.session_state.get("cfg_llm_context_window", C.LLM_CONTEXT_WINDOW_DEFAULT))
    if unlimited_context:
        st.caption(
            "**Unlimited mode:** all available sanitized analysis context is sent in one request. "
            "The selected provider or model may still reject a request larger than its physical context window."
        )
    else:
        st.caption(
            f"Analysis input budget: **{int(context_window * C.LLM_INPUT_BUDGET_RATIO):,} tokens** "
            f"(50% of the selected {context_window:,}-token window). The remaining half is reserved for output "
            "and tokenizer/provider variance to avoid context compression."
        )


def render_config_tab():
    st.markdown("### Configuration")
    _render_llm_integration()

    st.markdown("---")
    st.markdown("#### OSINT API Keys (optional)")
    oc1, oc2, oc3 = st.columns(3)
    with oc1:
        st.session_state["cfg_otx"] = st.text_input("OTX", type="password", value=st.session_state.get("cfg_otx"))
        st.session_state["cfg_vt"] = st.text_input("VirusTotal", type="password", value=st.session_state.get("cfg_vt"))
    with oc2:
        st.session_state["cfg_abuseipdb"] = st.text_input(
            "AbuseIPDB", type="password", value=st.session_state.get("cfg_abuseipdb")
        )
        st.session_state["cfg_greynoise"] = st.text_input(
            "GreyNoise", type="password", value=st.session_state.get("cfg_greynoise")
        )
    with oc3:
        st.session_state["cfg_shodan"] = st.text_input(
            "Shodan", type="password", value=st.session_state.get("cfg_shodan")
        )

    if st.button("Test Providers", help="Live-check each configured OSINT provider with a benign indicator"):
        probe_keys = {
            "OTX_KEY": st.session_state.get("cfg_otx", ""),
            "VT_KEY": st.session_state.get("cfg_vt", ""),
            "ABUSEIPDB_KEY": st.session_state.get("cfg_abuseipdb", ""),
            "GREYNOISE_KEY": st.session_state.get("cfg_greynoise", ""),
            "SHODAN_KEY": st.session_state.get("cfg_shodan", ""),
        }
        try:
            require_intel_egress(read_trusted_egress_policy(get_config_manager), "OSINT provider tests")
        except EgressDenied as exc:
            st.error(str(exc))
            probe_results = []
        else:
            with st.spinner("Probing OSINT providers…"):
                probe_results = probe_providers(probe_keys)
        for row in probe_results:
            provider, status, detail = row["provider"], row["status"], row.get("detail", "")
            if status == PROBE_RESULT_OK:
                st.success(f"✅ {provider}: key valid, provider reachable")
            elif status == PROBE_RESULT_INVALID_KEY:
                st.error(f"🔑 {provider}: invalid key ({detail})")
            elif status == PROBE_RESULT_RATE_LIMITED:
                st.warning(f"⏳ {provider}: rate limited — {detail}")
            elif status == PROBE_RESULT_UNREACHABLE:
                st.error(f"🌐 {provider}: unreachable — {detail}")
            else:
                st.info(f"➖ {provider}: no API key configured")

    st.markdown("---")
    st.markdown("#### Binary Paths (optional)")
    bp1, bp2 = st.columns(2)
    with bp1:
        zeek_path = st.text_input(
            "Zeek Binary Path", value=st.session_state.get("cfg_zeek_bin", ""), placeholder="Auto-detect"
        )
        st.session_state["cfg_zeek_bin"] = zeek_path

        # Check status
        from app.utils.common import find_bin

        resolved_zeek = find_bin("zeek", env_key="ZEEK_BIN", cfg_key="cfg_zeek_bin")
        if resolved_zeek:
            st.success(f"Found: `{resolved_zeek}`")
        else:
            st.error("Not found. Install Zeek or set path.")

    with bp2:
        tshark_path = st.text_input(
            "Tshark Binary Path", value=st.session_state.get("cfg_tshark_bin", ""), placeholder="Auto-detect"
        )
        st.session_state["cfg_tshark_bin"] = tshark_path

        resolved_tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
        if resolved_tshark:
            st.success(f"Found: `{resolved_tshark}`")
        else:
            st.error("Not found. Install Wireshark/Tshark.")

    st.markdown("---")
    st.markdown("#### YARA Rules")
    yara_dir = st.text_input(
        "YARA rules directory",
        key="cfg_yara_rules_dir",
        value=st.session_state.get("cfg_yara_rules_dir", ""),
        help=(
            "Folder containing .yar/.yara rule files. Scanned recursively at analysis time. "
            "In Docker, put rules under ./data/yara_rules — the data folder is mounted into the container."
        ),
    )
    if yara_dir.strip():
        _yara_path = pathlib.Path(yara_dir.strip()).expanduser()
        if not _yara_path.exists():
            st.warning(f"Directory not found: {_yara_path}")
        else:
            _yara_count = len(list(_yara_path.rglob("*.yar"))) + len(list(_yara_path.rglob("*.yara")))
            if _yara_count > 0:
                st.caption(f"✓ {_yara_count} rule file(s) found")
            else:
                st.warning("No .yar/.yara files in this directory")
    else:
        st.caption("Leave blank to use ./data/yara_rules when present.")

    st.markdown("---")
    st.markdown("#### Extraction / Analysis")
    st.caption(f"Maximum PCAP upload size: **{MAX_UPLOAD_SIZE_LABEL}**")
    st.session_state["cfg_limit_packets"] = st.number_input(
        "PyShark packet limit (0 = no limit)",
        min_value=0,
        value=int(st.session_state.get("cfg_limit_packets", C.DEFAULT_PYSHARK_LIMIT)),
        step=10000,
    )
    tc1, tc2, tc3, tc4, tc5 = st.columns(5)
    with tc1:
        st.session_state["cfg_do_pyshark"] = st.checkbox(
            "Run Packet Parsing (Tshark)", value=bool(st.session_state.get("cfg_do_pyshark", True))
        )
    with tc2:
        st.session_state["cfg_do_zeek"] = st.checkbox("Run Zeek", value=bool(st.session_state.get("cfg_do_zeek", True)))
    with tc3:
        st.session_state["cfg_do_carve"] = st.checkbox(
            "Carve HTTP bodies", value=bool(st.session_state.get("cfg_do_carve", True))
        )
    with tc4:
        st.session_state["cfg_do_yara"] = st.checkbox(
            "YARA Scan",
            value=bool(st.session_state.get("cfg_do_yara", True)),
            help="Scan carved files with YARA rules for malware detection",
        )
    with tc5:
        st.session_state["cfg_pre_count"] = st.checkbox(
            "Pre-count packets", value=bool(st.session_state.get("cfg_pre_count", C.PRECNT_DEFAULT))
        )

    osint_col1, _ = st.columns([3, 1])
    with osint_col1:
        st.session_state["cfg_osint_top_ips"] = st.number_input(
            "OSINT: Top N public IPs to enrich (0 = all)",
            min_value=0,
            max_value=1000,
            value=int(st.session_state.get("cfg_osint_top_ips", 50)),
            step=5,
        )
        st.session_state["cfg_osint_cache_enabled"] = st.checkbox(
            "Enable OSINT Cache",
            value=bool(st.session_state.get("cfg_osint_cache_enabled", False)),
            help="Cache OSINT API responses to speed up repeated analysis. Disable for fresh results.",
        )

    st.markdown("---")
    st.markdown("#### Map Visualization")
    st.caption("Select your 'Home' location to draw connectivity links for local traffic on the world map.")

    continents = geo_data.get_continents()
    curr_cont = st.session_state.get("cfg_home_continent", "")
    cont_idx = continents.index(curr_cont) if curr_cont in continents else 0

    sel_cont = st.selectbox("Continent", continents, index=cont_idx)
    st.session_state["cfg_home_continent"] = sel_cont

    countries = geo_data.get_countries(sel_cont)
    curr_coun = st.session_state.get("cfg_home_country", "")
    coun_idx = countries.index(curr_coun) if curr_coun in countries else 0

    sel_coun = st.selectbox("Country", countries, index=coun_idx)
    st.session_state["cfg_home_country"] = sel_coun

    cities = geo_data.get_cities(sel_coun)
    curr_city = st.session_state.get("cfg_home_city", "")
    city_idx = cities.index(curr_city) if curr_city in cities else 0

    sel_city = st.selectbox("City", cities, index=city_idx)
    st.session_state["cfg_home_city"] = sel_city

    # Update lat/lon based on selected city
    if sel_city:
        lat, lon = geo_data.get_location_details(sel_city, sel_coun)
        st.session_state["cfg_home_lat"] = lat
        st.session_state["cfg_home_lon"] = lon

    mcol1, mcol2, _ = st.columns([1, 1, 2])
    with mcol1:
        st.number_input(
            "Resolved Latitude", value=float(st.session_state.get("cfg_home_lat", 0.0)), format="%.4f", disabled=True
        )
    with mcol2:
        st.number_input(
            "Resolved Longitude", value=float(st.session_state.get("cfg_home_lon", 0.0)), format="%.4f", disabled=True
        )

    st.markdown("---")
    st.markdown("#### Save / Load Configuration")
    st.caption("Save your settings to persist across sessions. API keys are encrypted.")

    col_buttons = st.columns([1, 1, 1, 1, 1, 3])
    with col_buttons[0]:
        if st.button("Save Config", type="primary"):
            if save_config():
                st.success("Config saved!")
            else:
                st.error(st.session_state.pop("_save_config_error", None) or "Failed to save config.")
    with col_buttons[1]:
        st.button("Load Config", on_click=_load_config_from_button)
        load_result = st.session_state.pop(_CONFIG_LOAD_RESULT_KEY, None)
        if load_result is True:
            st.success("Config loaded!")
            if st.session_state.pop(_PROFILE_FALLBACK_KEY, False):
                st.warning("The saved detection profile is missing or invalid. Using the default detection profile.")
        elif load_result is False:
            st.error("Failed to load config.")
    with col_buttons[2]:
        if st.button("Apply & Rerun"):
            st.rerun()
    with col_buttons[3]:
        if st.button("Reset Defaults"):
            for k in list(st.session_state.keys()):
                if k.startswith("cfg_"):
                    del st.session_state[k]
            # Clear saved config
            get_config_manager().clear()
            st.session_state.pop(_CONFIG_INITIALIZED_KEY, None)
            init_config_defaults()
            st.success("Config reset to defaults.")
            st.rerun()
    st.markdown("---")
    st.markdown("#### Database & Data Management")
    st.caption("Granular controls to clear specific types of stored data. Use with caution.")

    @st.dialog("Confirm Clear PCAP Data")
    def _confirm_clear_pcap():
        st.warning("This will permanently delete all PCAP data. This cannot be undone.")
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Cancel", width="stretch", key="cancel_clear_pcap"):
                st.rerun()
        with col2:
            if st.button("Confirm Delete", type="primary", width="stretch", key="confirm_clear_pcap"):
                try:
                    paths = DataPaths.resolve()
                    for item in paths.root.iterdir():
                        if item.is_dir() and not item.is_symlink():
                            shutil.rmtree(item)
                        elif item.is_file() and not item.is_symlink() and item.suffix != ".db":
                            item.unlink()
                    paths.carved.mkdir(parents=True, exist_ok=True)
                    paths.zeek.mkdir(parents=True, exist_ok=True)
                    st.toast("PCAP data cleared")
                    st.rerun()
                except Exception as e:
                    logger.error("Error clearing PCAP data: %s", e)
                    st.error("Failed to clear PCAP data. Check logs for details.")

    @st.dialog("Confirm Clear OSINT Cache")
    def _confirm_clear_osint():
        st.warning("This will permanently delete the OSINT cache. This cannot be undone.")
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Cancel", width="stretch", key="cancel_clear_osint"):
                st.rerun()
        with col2:
            if st.button("Confirm Delete", type="primary", width="stretch", key="confirm_clear_osint"):
                try:
                    count = get_osint_cache().invalidate()
                    st.toast(f"OSINT cache cleared ({count} entries)")
                    st.rerun()
                except Exception as e:
                    logger.error("Error clearing OSINT cache: %s", e)
                    st.error("Failed to clear OSINT cache. Check logs for details.")

    @st.dialog("Confirm Clear Cases")
    def _confirm_clear_cases():
        st.warning("This will permanently delete all cases, analyses, and notes. This cannot be undone.")
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Cancel", width="stretch", key="cancel_clear_cases"):
                st.rerun()
        with col2:
            if st.button("Confirm Delete", type="primary", width="stretch", key="confirm_clear_cases"):
                try:
                    if CaseRepository().clear_all():
                        st.toast("Cases and analyses cleared")
                        st.rerun()
                    else:
                        st.error("Failed to clear cases.")
                except Exception as e:
                    logger.error("Error clearing cases: %s", e)
                    st.error("Failed to clear cases. Check logs for details.")

    dcol1, dcol2, dcol3 = st.columns(3)
    with dcol1:
        clear_help = "Delete all uploaded PCAPs and extracted files (Zeek, carved files)"
        if st.button("🗑️ Clear PCAP Data", type="secondary", help=clear_help):
            _confirm_clear_pcap()

    with dcol2:
        if st.button("🗑️ Clear OSINT Cache", type="secondary", help="Clear the OSINT cache in SQLite"):
            _confirm_clear_osint()

    with dcol3:
        if st.button("🗑️ Clear Cases", type="secondary", help="Clear all cases, analyses, and notes from database"):
            _confirm_clear_cases()

    st.markdown("---")
    with st.expander("Runtime Logs"):
        logs = st.session_state.get("runtime_logs", [])
        if logs:
            st.code("\n".join(logs))
        else:
            st.info("No runtime logs.")
