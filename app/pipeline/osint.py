from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import json
import logging
import re
import socket
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from email.utils import parsedate_to_datetime
from typing import Any, TypedDict, cast
from urllib.parse import quote

from app import config as C
from app.contracts.osint import provider_payload
from app.llm.deadline import call_until_deadline
from app.pipeline.geoip import GeoIP
from app.pipeline.osint_cache import get_osint_cache
from app.pipeline.progress import JobDeadline, PhaseHandle
from app.security.opsec import MAX_HTTP_RESPONSE_BYTES, hardened_session
from app.utils.common import resolve_ip
from app.utils.logger import streamlit_script_context_active, streamlit_session_state
from app.utils.network_utils import _validate_domain, is_public_ip

logger = logging.getLogger(__name__)

# Indirection so tests can observe/skip backoff sleeps without patching time globally.
_sleep = time.sleep

# Credential query names, longest first so ``access_token`` wins over ``token``.
# A leading segment (``x-``, ``otx-``) is allowed; the name itself must be one of
# these words so ``monkey`` is not treated as ``key``.
_CREDENTIAL_QUERY_RE = re.compile(
    r"(?i)([?&](?:[A-Za-z0-9]+[-_])*"
    r"(?:access[-_]?token|client[-_]?secret|api[-_]?key|apikey|authorization|password|secret|token|auth|key)=)"
    r"([^&#\s\"']*)"
)
_CREDENTIAL_NAME_RE = re.compile(
    r"(?i)(?:^|[-_])(?:access[-_]?token|client[-_]?secret|api[-_]?key|apikey|authorization|password|secret|token|auth|key)$"
)
_REDACT_FIELDS = ("_error", "_url", "_detail", "_raw")
# A 1- or 2-character secret must not swallow unrelated letters ("A" inside "category").
_SHORT_SECRET = 2


def _mask_configured_secret(text: str, secret: str) -> str:
    """Replace one configured secret.

    Values of one or two characters match only as a whole token so ``A`` does not
    redact ``category``. Settings reject provider keys shorter than 8 characters;
    those 1-2 character boundaries remain for anything that still reaches this
    helper. A key of three or more characters is replaced wherever it occurs,
    including as a prefix of a longer token. The secret is escaped when it is
    used as a regular expression.
    """
    if len(secret) <= _SHORT_SECRET:
        pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(secret)}(?![A-Za-z0-9])")
        return pattern.sub("***", text)
    return text.replace(secret, "***")


def redact_secrets(text: str | None, secrets: Iterable[str] | None = None) -> str:
    """Mask credential query parameters and any nonempty configured secret.

    Query names such as ``key``, ``apikey``, ``api_key``, ``token`` and
    ``access_token`` are matched case-insensitively. ``secrets`` are removed
    wherever they appear, including percent-encoded forms, so a provider that
    puts the key in a header cannot leak it through ``str(exc)`` either. There
    is no minimum length: settings accept any nonempty key.

    Args:
        text: Error, URL or log text. None is treated as empty.
        secrets: Configured key values to erase in addition to query parameters.

    Returns:
        Text safe to store on a case or write to a log.
    """
    if not text:
        return "" if text is None else text
    redacted = _CREDENTIAL_QUERY_RE.sub(lambda match: f"{match.group(1)}***", str(text))
    literals: list[str] = []
    for secret in secrets or ():
        if not isinstance(secret, str):
            continue
        cleaned = secret.strip()
        if not cleaned:
            continue
        literals.append(cleaned)
        encoded = quote(cleaned, safe="")
        if encoded != cleaned:
            literals.append(encoded)
    for literal in sorted(set(literals), key=len, reverse=True):
        redacted = _mask_configured_secret(redacted, literal)
    return redacted


def _credential_values(*sources: Mapping | None, extra: Iterable[str] | None = None) -> list[str]:
    """Collect nonempty API-key values from request headers, query params and extras."""
    found: list[str] = []
    for source in sources:
        if not isinstance(source, Mapping):
            continue
        for name, value in source.items():
            if isinstance(value, str) and value.strip() and _CREDENTIAL_NAME_RE.search(str(name)):
                found.append(value.strip())
    found.extend(value.strip() for value in extra or () if isinstance(value, str) and value.strip())
    return found


def _redact_provider_payload(payload: Any, *sources: Mapping | None, extra: Iterable[str] | None = None) -> Any:
    """Redact secret-bearing fields on a stored provider result."""
    if not isinstance(payload, dict) or not any(isinstance(payload.get(field), str) for field in _REDACT_FIELDS):
        return payload
    secrets = _credential_values(*sources, extra=extra)
    redacted = dict(payload)
    for field in _REDACT_FIELDS:
        value = redacted.get(field)
        if isinstance(value, str):
            redacted[field] = redact_secrets(value, secrets)
    return redacted


# Thread-local storage for per-thread HTTP sessions (connection pooling is
# per-session and requests.Session is not thread-safe).
_thread_local = threading.local()


def _get_session():
    """Get or create a thread-local hardened HTTP session."""
    if not hasattr(_thread_local, "session"):
        _thread_local.session = hardened_session(timeout=12)
    return _thread_local.session


def _track_request_sockets(session: Any, register_socket: Callable[[socket.socket], None]) -> None:
    """Expose a deadline-bound Requests session's active sockets for cancellation.

    Closing a Requests session clears its connection pools but does not close a
    socket still waiting for response headers. A private pool class records
    each socket before the blocking header read so the deadline can shut it
    down. Fake sessions used by tests keep their own behavior.
    """
    from requests import Session
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

    if not isinstance(session, Session):
        return

    class TrackedHTTPConnection(HTTPConnection):
        def _new_conn(self):
            sock = super()._new_conn()
            register_socket(sock)
            return sock

    class TrackedHTTPSConnection(HTTPSConnection):
        def _new_conn(self):
            sock = super()._new_conn()
            register_socket(sock)
            return sock

        def connect(self):
            super().connect()
            if self.sock is not None:
                register_socket(self.sock)

    class TrackedHTTPPool(HTTPConnectionPool):
        ConnectionCls = TrackedHTTPConnection

    class TrackedHTTPSPool(HTTPSConnectionPool):
        ConnectionCls = TrackedHTTPSConnection

    for scheme, pool_class in (("http", TrackedHTTPPool), ("https", TrackedHTTPSPool)):
        adapter = session.get_adapter(f"{scheme}://")
        if isinstance(adapter, HTTPAdapter):
            manager = adapter.poolmanager
            manager.pool_classes_by_scheme = dict(manager.pool_classes_by_scheme)
            manager.pool_classes_by_scheme[scheme] = pool_class


# Global cache instance (lazy loaded)
_cache = None


def _get_cache():
    """Get or create the cache instance.

    The enabled flag is deliberately NOT touched here. This runs on every query,
    including from provider pool threads; it used to re-read
    ``st.session_state["cfg_osint_cache_enabled"]`` each time, which outside a live
    Streamlit script thread (API / agent workers, and those pool threads) silently
    reads an empty bare-mode session, returns the default ``False`` and switched
    the cache off. :func:`enrich` now resolves the setting once per run via
    :func:`resolve_cache_enabled`.
    """
    global _cache
    if _cache is None:
        _cache = get_osint_cache()
    return _cache


def resolve_cache_enabled(explicit: bool | None = None) -> bool:
    """Decide whether the OSINT response cache is on for this run.

    Resolution order:
        1. ``explicit`` — the caller's parameter, when not None.
        2. ``st.session_state["cfg_osint_cache_enabled"]`` — only when the calling
           thread really is inside a Streamlit script run.
        3. The persisted ``cfg_osint_cache_enabled`` config value (what headless
           API / agent workers get).
        4. ``False`` (the shipped default) if the config cannot be read.

    Args:
        explicit: Caller override; None means "look it up".

    Returns:
        True when responses should be read from / written to the cache.
    """
    if explicit is not None:
        return bool(explicit)
    if streamlit_script_context_active():
        state = streamlit_session_state()
        try:
            if state is not None and "cfg_osint_cache_enabled" in state:
                return bool(state["cfg_osint_cache_enabled"])
        except Exception:
            logger.debug("Could not read the OSINT cache setting from the Streamlit session")
    try:
        from app.utils.config_manager import get_config_manager

        return bool(get_config_manager().get("cfg_osint_cache_enabled", False))
    except Exception as e:
        logger.debug("OSINT cache setting unavailable from saved config: %s", redact_secrets(str(e)))
        return False


def _retry_after_seconds(response) -> float | None:
    """Parse a ``Retry-After`` header (delta-seconds or HTTP-date) into seconds."""
    headers = getattr(response, "headers", None)
    if not isinstance(headers, Mapping):
        return None
    raw = headers.get("Retry-After")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return max(0.0, float(raw))
    if not isinstance(raw, str) or not raw.strip():
        return None
    raw = raw.strip()
    try:
        return max(0.0, float(raw))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(raw)
        return max(0.0, when.timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return None


class ProviderGuard:
    """Per-run, per-provider circuit breaker and failure tally (thread-safe).

    A provider that keeps answering 429 / 5xx is not going to recover within one
    enrichment run, and hammering it burns quota and wall-clock. After
    ``threshold`` consecutive indicators exhaust their retries the provider is
    "open": no further requests are sent to it this run, and each skipped lookup is
    recorded so the result can say the provider's coverage is incomplete.
    """

    def __init__(
        self,
        threshold: int | None = None,
        *,
        sleep_budget: float | None = None,
        cache_enabled: bool | None = None,
        should_skip: Callable[[], bool] | None = None,
        deadline: JobDeadline | None = None,
        on_request: Callable[[str], None] | None = None,
    ) -> None:
        """Create the guard for one enrichment run.

        Args:
            threshold: Consecutive failed indicators that open a provider's breaker.
            sleep_budget: Total backoff seconds one provider may cost this run
                (default ``C.OSINT_PROVIDER_SLEEP_BUDGET_SECONDS``).
            should_skip: The phase's skip check; lets a backoff sleep be interrupted.
            deadline: Absolute job deadline for this enrichment run.
            on_request: Called for each provider request attempt, including retries.
        """
        self.threshold = max(1, int(threshold if threshold is not None else C.OSINT_BREAKER_THRESHOLD))
        budget = C.OSINT_PROVIDER_SLEEP_BUDGET_SECONDS if sleep_budget is None else sleep_budget
        self.sleep_budget = max(0.0, float(budget))
        self.cache_enabled = cache_enabled
        self.should_skip = should_skip
        self.deadline = deadline
        self.on_request = on_request
        self._slept: dict[str, float] = {}
        self._lock = threading.Lock()
        self._consecutive: dict[str, int] = {}
        self._open: dict[str, str] = {}
        self._open_kind: dict[str, str] = {}
        self._stats: dict[str, dict[str, int]] = {}
        self.network_calls = 0
        self._request_counts: dict[str, int] = {}

    def _stat(self, provider: str) -> dict[str, int]:
        return self._stats.setdefault(provider, {"rate_limited": 0, "server_errors": 0, "retries": 0, "skipped": 0})

    def open_reason(self, provider: str) -> str | None:
        """Return why ``provider`` is disabled for this run, or None if it is usable."""
        with self._lock:
            return self._open.get(provider)

    def note_call(self, provider: str) -> None:
        with self._lock:
            self.network_calls += 1
            self._request_counts[provider] = self._request_counts.get(provider, 0) + 1
            if self.on_request is not None:
                self.on_request(provider)

    def request_counts(self) -> dict[str, int]:
        """Per-provider outbound request attempts, including retries."""
        with self._lock:
            return dict(self._request_counts)

    def note_retry(self, provider: str) -> None:
        with self._lock:
            self._stat(provider)["retries"] += 1

    def note_skip(self, provider: str) -> None:
        with self._lock:
            self._stat(provider)["skipped"] += 1

    def record_ok(self, provider: str) -> None:
        """A non-throttled answer: the provider is healthy, reset its failure streak."""
        with self._lock:
            self._consecutive[provider] = 0

    def record_failure(self, provider: str, kind: str, *, trip_now: bool = False, detail: str = "") -> None:
        """Record one indicator that ended throttled (``rate_limited``) or 5xx (``server_errors``)."""
        with self._lock:
            self._stat(provider)[kind] += 1
            streak = self._consecutive.get(provider, 0) + 1
            self._consecutive[provider] = streak
            if provider in self._open or not (trip_now or streak >= self.threshold):
                return
            label = "rate limited" if kind == "rate_limited" else "server errors"
            reason = f"{label}: {detail}" if detail else f"{streak} consecutive lookups ended {label}"
            self._open[provider] = reason
            self._open_kind[provider] = kind
        logger.warning("OSINT provider %s disabled for the rest of this run: %s", provider, redact_secrets(reason))

    def reserve_sleep(self, provider: str, delay: float, kind: str) -> bool:
        """Charge one backoff sleep to the provider's per-run budget.

        A provider that alternates successes with throttled answers resets its
        failure streak every time, so the streak alone never opens the breaker
        while each failing lookup still costs up to two full backoff sleeps. When
        the next sleep would exceed the budget the breaker opens instead.

        Args:
            provider: Breaker identity.
            delay: Seconds about to be slept.
            kind: ``rate_limited`` or ``server_errors`` (recorded if the breaker opens).

        Returns:
            True when the sleep may go ahead; False when the provider was disabled.
        """
        with self._lock:
            spent = self._slept.get(provider, 0.0)
            allowed = spent + delay <= self.sleep_budget
            if allowed:
                self._slept[provider] = spent + delay
        if not allowed:
            self.record_failure(
                provider,
                kind,
                trip_now=True,
                detail=f"retry backoff budget of {int(self.sleep_budget)}s for this run is used up",
            )
        return allowed

    def skip_requested(self) -> bool:
        """Whether the analyst asked to skip the phase (never raises)."""
        if self.deadline is not None and self.deadline.expired():
            return True
        if self.should_skip is None:
            return False
        try:
            return bool(self.should_skip())
        except Exception:
            return False

    def open_kind(self, provider: str) -> str:
        with self._lock:
            return self._open_kind.get(provider, "rate_limited")

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """Health summary for providers that had any trouble (empty when all were fine)."""
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            for provider in sorted(set(self._stats) | set(self._open)):
                stats = dict(self._stats.get(provider) or {})
                if not any(stats.values()) and provider not in self._open:
                    continue
                out[provider] = {
                    "circuit_open": provider in self._open,
                    "reason": self._open.get(provider, ""),
                    "rate_limited": stats.get("rate_limited", 0),
                    "server_errors": stats.get("server_errors", 0),
                    "retries": stats.get("retries", 0),
                    "skipped": stats.get("skipped", 0),
                }
            return out


def _circuit_open_result(provider: str, guard: ProviderGuard) -> dict:
    """Placeholder result for a lookup that was not sent because the breaker is open.

    The ``_error`` text keeps :func:`provider_status` classifying the provider as
    ``rate_limited`` (or ``error`` for 5xx) exactly as a live failure would.
    """
    reason = guard.open_reason(provider) or ""
    prefix = "rate limited" if guard.open_kind(provider) == "rate_limited" else "provider unavailable"
    return {
        "_error": f"{prefix}: skipped, provider disabled for this run",
        "_detail": reason,
        "_skipped": True,
        "_circuit_open": True,
    }


class _DeadlineRequestOptions(TypedDict, total=False):
    timeout: float
    deadline: JobDeadline | None


def _j_with_retry(url, headers=None, params=None, *, provider: str = "", guard: ProviderGuard | None = None) -> dict:
    """``_j`` plus bounded retry for throttling (429) and server errors (5xx).

    Honours ``Retry-After`` up to ``C.OSINT_RETRY_AFTER_MAX_SECONDS``; otherwise
    backs off exponentially. Every sleep is charged to the provider's per-run budget
    (``C.OSINT_PROVIDER_SLEEP_BUDGET_SECONDS``) and is interrupted by a phase skip.
    A ``Retry-After`` longer than ``C.OSINT_RETRY_AFTER_MAX_SECONDS`` means the quota
    will not come back during this run, so the provider's breaker is opened immediately
    instead of sleeping.

    Args:
        url: Request URL.
        headers: Request headers.
        params: Query parameters.
        provider: Provider name used for breaker accounting.
        guard: Per-run breaker; None disables breaker accounting (retries still apply).

    Returns:
        The provider payload or an ``_error`` / ``_nodata`` dict, as ``_j`` returns.
    """
    max_retries = max(0, int(C.OSINT_MAX_RETRIES))
    max_wait = float(C.OSINT_RETRY_AFTER_MAX_SECONDS)
    attempt = 0
    while True:
        if guard is not None and guard.skip_requested():
            return {"_error": "job deadline or phase skip reached", "_skipped": True}
        remaining = guard.deadline.remaining_seconds() if guard is not None and guard.deadline is not None else None
        if remaining is not None and remaining <= 0:
            return {"_error": "job deadline reached", "_skipped": True}
        if guard is not None:
            guard.note_call(provider)
        request_options: _DeadlineRequestOptions = (
            {"timeout": min(12.0, remaining), "deadline": cast(ProviderGuard, guard).deadline}
            if remaining is not None
            else {}
        )
        result = _j(url, headers=headers, params=params, **request_options)
        if guard is not None and guard.skip_requested():
            return {"_error": "job deadline or phase skip reached", "_skipped": True}
        if isinstance(result, dict) and result.get("_skipped"):
            return result
        status = result.get("_status") if isinstance(result, dict) else None
        throttled = status == 429
        server_error = isinstance(status, int) and 500 <= status < 600
        if not (throttled or server_error):
            if guard is not None:
                guard.record_ok(provider)
            return result

        kind = "rate_limited" if throttled else "server_errors"
        retry_after = result.get("_retry_after")
        if isinstance(retry_after, (int, float)) and retry_after > max_wait:
            if guard is not None:
                guard.record_failure(
                    provider, kind, trip_now=True, detail=f"Retry-After {int(retry_after)}s exceeds {int(max_wait)}s"
                )
            return result
        if attempt >= max_retries or (guard is not None and guard.open_reason(provider)):
            if guard is not None:
                guard.record_failure(provider, kind)
            return result

        delay = retry_after if isinstance(retry_after, (int, float)) else C.OSINT_BACKOFF_BASE_SECONDS * (2**attempt)
        delay = max(0.0, min(float(delay), max_wait))
        logger.info(
            "OSINT %s answered HTTP %s; retry %d/%d in %.1fs", provider or url, status, attempt + 1, max_retries, delay
        )
        if guard is not None:
            if not guard.reserve_sleep(provider, delay, kind):
                return result  # backoff budget used up: the breaker is now open
            guard.note_retry(provider)
            if not _backoff_sleep(delay, guard):
                return result  # the analyst skipped the phase during the wait
        else:
            _sleep(delay)
        attempt += 1


def _backoff_sleep(delay: float, guard: ProviderGuard) -> bool:
    """Sleep ``delay`` seconds, in short slices when a skip check is available.

    Returns:
        False when the phase was skipped before the full delay had passed.
    """
    if guard.should_skip is None and guard.deadline is None:
        _sleep(delay)
        return True
    step = max(0.05, float(C.OSINT_SLEEP_SLICE_SECONDS))
    remaining = float(delay)
    while remaining > 0:
        if guard.skip_requested():
            return False
        budget = guard.deadline.remaining_seconds() if guard.deadline is not None else remaining
        if budget <= 0:
            return False
        chunk = min(step, remaining, budget)
        _sleep(chunk)
        remaining -= chunk
    return not guard.skip_requested()


def _read_deadline_response(response, deadline: JobDeadline) -> bytes:
    """Consume a streamed provider body while enforcing one absolute deadline."""
    body = bytearray()
    for chunk in response.iter_content(chunk_size=32 * 1024):
        if deadline.expired():
            raise TimeoutError("job deadline reached while reading provider response")
        if len(chunk) > MAX_HTTP_RESPONSE_BYTES - len(body):
            raise ValueError("HTTP response size limit exceeded")
        body.extend(chunk)
    if deadline.expired():
        raise TimeoutError("job deadline reached while reading provider response")
    return bytes(body)


def _j_once(
    url,
    headers=None,
    params=None,
    *,
    session,
    timeout: float | None = None,
    deadline: JobDeadline | None = None,
    on_response: Callable[[Any], None] | None = None,
):
    """Perform one provider request and consume its body in the calling thread."""
    r = None
    try:
        request_options = {"timeout": timeout} if timeout is not None else {}
        if deadline is not None:
            request_options["stream"] = True
        r = session.get(url, headers=headers or {}, params=params or {}, **request_options)
        if on_response is not None:
            on_response(r)
        parsed_body = None
        body_text = None
        if deadline is not None:
            body_bytes = _read_deadline_response(r, deadline)
            body_text = body_bytes.decode(getattr(r, "encoding", None) or "utf-8", errors="replace")
            try:
                parsed_body = json.loads(body_bytes)
            except (ValueError, UnicodeDecodeError):
                if r.status_code == 200:
                    parsed_body = {"_raw": body_text}
        if r.status_code == 200:
            if deadline is not None:
                result = parsed_body
            else:
                try:
                    result = r.json()
                except Exception:
                    result = {"_raw": r.text}
            if not isinstance(result, dict):
                result = {"_error": "expected a JSON object from provider", "_url": url}
        elif r.status_code == 404:
            # Normal negative result — Shodan returns 404 for IPs it has never
            # scanned, VT/OTX return 404 for unknown domains. The provider is
            # working; it simply knows nothing about this indicator.
            result = {"_nodata": True, "_url": url}
        elif r.status_code in (401, 403):
            result = {"_error": f"auth failed (HTTP {r.status_code})", "_url": url, "_status": r.status_code}
        elif r.status_code == 429:
            result = {
                "_error": "rate limited",
                "_detail": (
                    _rate_limit_detail(r, parsed_body=parsed_body, body_text=body_text)
                    if deadline is not None
                    else _rate_limit_detail(r)
                ),
                "_url": url,
                "_status": 429,
                "_retry_after": _retry_after_seconds(r),
            }
        else:
            result = {
                "_error": f"HTTP {r.status_code}",
                "_url": url,
                "_status": r.status_code,
                "_retry_after": _retry_after_seconds(r),
            }
    except Exception as e:
        # requests.ConnectionError includes the full URL. Shodan's key is a query
        # parameter, so str(e) would otherwise be stored on the case as _error.
        result = (
            {"_error": "job deadline reached", "_skipped": True}
            if deadline is not None and deadline.expired()
            else {"_error": str(e), "_url": url}
        )
    finally:
        if deadline is not None and r is not None:
            r.close()
    return _redact_provider_payload(result, headers, params)


def _j(url, headers=None, params=None, *, timeout: float | None = None, deadline: JobDeadline | None = None):
    """Bound the entire provider request, including response headers, by the job deadline."""
    if deadline is None:
        return _j_once(url, headers, params, session=_get_session(), timeout=timeout)

    active: dict[str, Any] = {"session": None, "response": None, "sockets": []}
    active_lock = threading.Lock()
    cancelled = threading.Event()

    def close_socket(sock: socket.socket) -> None:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            sock.close()

    def register_socket(sock: socket.socket) -> None:
        with active_lock:
            active["sockets"].append(sock)
            expired = cancelled.is_set()
        if expired:
            close_socket(sock)

    def close_active() -> None:
        cancelled.set()
        with active_lock:
            sockets = list(active["sockets"])
            response, session = active["response"], active["session"]
        for sock in sockets:
            close_socket(sock)
        for resource in (response, session):
            close = getattr(resource, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    logger.debug("Could not close expired OSINT request resource", exc_info=False)

    def on_response(response: Any) -> None:
        with active_lock:
            active["response"] = response
            expired = cancelled.is_set()
        if expired:
            response.close()

    def consume() -> dict:
        session = _get_session()
        with active_lock:
            active["session"] = session
            expired = cancelled.is_set()
        if expired:
            close_active()
            return {"_error": "job deadline reached", "_skipped": True}
        _track_request_sockets(session, register_socket)
        if cancelled.is_set():
            close_active()
            return {"_error": "job deadline reached", "_skipped": True}
        try:
            return _j_once(
                url,
                headers,
                params,
                session=session,
                timeout=timeout,
                deadline=deadline,
                on_response=on_response,
            )
        finally:
            close = getattr(session, "close", None)
            if callable(close):
                close()

    try:
        return call_until_deadline(consume, deadline.expires_at, close=close_active, name="osint-deadline")
    except TimeoutError:
        cancelled.set()
        return {"_error": "job deadline reached", "_skipped": True}


def _cached_query(indicator: str, provider: str, query_fn, *, enabled: bool | None = None) -> dict:
    """
    Query with caching support.

    Args:
        indicator: IP or domain to query
        provider: Provider name for cache key
        query_fn: Function to call if cache miss

    Returns:
        Cached or fresh response
    """
    if enabled is False:
        return query_fn()
    cache = _get_cache()
    options = {} if enabled is None else {"enabled": enabled}

    # Try cache first
    cached = cache.get(indicator, provider, **options)
    if cached is not None:
        cached["_cached"] = True
        return cached

    # Cache miss - make API call
    result = query_fn()

    # Cache successful payloads AND clean negative results (_nodata) — the
    # provider will answer 404 for the same unknown indicator every time, so
    # re-querying only burns quota. Transient failures (_error: auth, rate
    # limit, network) stay uncached so they retry on the next run.
    if "_error" not in result:
        cache.set(indicator, provider, result, **options)

    return result


def provider_status(results: list[dict | None]) -> str:
    """Classify a provider's health from all its per-indicator results.

    Returns one of: "ok" (any successful payload), "rate_limited", "auth_failed",
    "error", "nodata" (queried, every answer was a clean 404), "none" (never queried).
    Precedence: ok > rate_limited > auth_failed > error > nodata > none.
    """
    seen_rate_limited = seen_auth_failed = seen_error = seen_nodata = False
    for r in results or []:
        if not isinstance(r, dict):
            continue
        err = r.get("_error")
        if err:
            err_text = str(err).lower()
            if "rate limited" in err_text:
                seen_rate_limited = True
            elif "auth failed" in err_text:
                seen_auth_failed = True
            else:
                seen_error = True
        elif r.get("_nodata"):
            seen_nodata = True
        else:
            # Any successful payload proves the provider works.
            return "ok"
    if seen_rate_limited:
        return "rate_limited"
    if seen_auth_failed:
        return "auth_failed"
    if seen_error:
        return "error"
    if seen_nodata:
        return "nodata"
    return "none"


def _query_provider(
    indicator: str,
    provider: str,
    key_name: str,
    keys: dict[str, str],
    url: str,
    *,
    headers: dict | None = None,
    params: dict | None = None,
    guard: ProviderGuard | None = None,
    guard_name: str | None = None,
) -> tuple[dict | None, bool]:
    """Query a single OSINT provider with caching, retry and circuit breaking.

    Args:
        indicator: IP or domain.
        provider: Cache namespace for this provider/indicator type.
        key_name: Name of the API key in ``keys``.
        keys: API key mapping.
        url: Fully substituted request URL.
        headers: Header template (``__KEY__`` is replaced by the API key).
        params: Query-parameter template (same substitution).
        guard: Per-run breaker shared by all lookups of one ``enrich`` call.
        guard_name: Breaker identity (the provider's result key, so VirusTotal IP
            and domain lookups share one quota view). Defaults to ``provider``.

    Returns (result_dict, was_cached) or (None, False) if the key is missing.
    """
    api_key = keys.get(key_name)
    if not api_key:
        return None, False

    final_headers = {k: (api_key if v == "__KEY__" else v) for k, v in (headers or {}).items()}
    final_params = {k: (api_key if v == "__KEY__" else v) for k, v in (params or {}).items()}
    name = guard_name or provider

    def _fetch() -> dict:
        # Checked on a cache miss only: cached answers are still served while open.
        if guard is not None and guard.open_reason(name):
            guard.note_skip(name)
            return _circuit_open_result(name, guard)
        reply = _j_with_retry(
            url, headers=final_headers or None, params=final_params or None, provider=name, guard=guard
        )
        return provider_payload(name, reply)

    # Keep each credential's in-flight writes and persisted hits in its own namespace.
    scope = hashlib.sha256(api_key.encode()).hexdigest()
    result = _cached_query(f"{indicator}|{scope}", provider, _fetch, enabled=guard.cache_enabled if guard else None)
    result = provider_payload(name, result)
    return result, bool(result.get("_cached"))


# Provider definitions: (result_key, cache_provider, key_name, url_template, headers, params)
_IP_PROVIDERS = [
    (
        "greynoise",
        "greynoise",
        "GREYNOISE_KEY",
        "https://api.greynoise.io/v3/community/{indicator}",
        {"key": "__KEY__", "Accept": "application/json"},
        None,
    ),
    (
        "abuseipdb",
        "abuseipdb",
        "ABUSEIPDB_KEY",
        "https://api.abuseipdb.com/api/v2/check",
        {"Key": "__KEY__", "Accept": "application/json"},
        {"ipAddress": "{indicator}", "maxAgeInDays": "90"},
    ),
    (
        "vt",
        "vt_ip",
        "VT_KEY",
        "https://www.virustotal.com/api/v3/ip_addresses/{indicator}",
        {"x-apikey": "__KEY__"},
        None,
    ),
    (
        "shodan",
        "shodan",
        "SHODAN_KEY",
        "https://api.shodan.io/shodan/host/{indicator}",
        None,
        {"key": "__KEY__"},
    ),
]

_DOMAIN_PROVIDERS = [
    (
        "vt",
        "vt_domain",
        "VT_KEY",
        "https://www.virustotal.com/api/v3/domains/{indicator}",
        {"x-apikey": "__KEY__"},
        None,
    ),
    (
        "otx",
        "otx",
        "OTX_KEY",
        "https://otx.alienvault.com/api/v1/indicators/domain/{indicator}/general",
        {"X-OTX-API-KEY": "__KEY__"},
        None,
    ),
]


# ---------------------------------------------------------------------------
# Provider connectivity probes
# ---------------------------------------------------------------------------

PROBE_RESULT_OK = "ok"
PROBE_RESULT_INVALID_KEY = "invalid_key"
PROBE_RESULT_RATE_LIMITED = "rate_limited"
PROBE_RESULT_UNREACHABLE = "unreachable"
PROBE_RESULT_NO_KEY = "no_key"

# Benign, well-known indicators used for live probes
_PROBE_IP = "8.8.8.8"
_PROBE_DOMAIN = "google.com"

# Display names consistent with the Config tab key inputs
_PROVIDER_DISPLAY_NAMES = {
    "greynoise": "GreyNoise",
    "abuseipdb": "AbuseIPDB",
    "vt": "VirusTotal",
    "shodan": "Shodan",
    "otx": "OTX",
}


def _rate_limit_detail(response, *, parsed_body=None, body_text: str | None = None) -> str:
    """Extract plan/quota text from a 429 body for display (e.g. GreyNoise plan info)."""
    if body_text is None:
        try:
            body = response.json()
        except Exception:
            body = None
    else:
        body = parsed_body
    if isinstance(body, dict):
        parts = [str(body[k]) for k in ("message", "plan", "rate_limit") if body.get(k)]
        if parts:
            return "; ".join(parts)[:300]
        return str(body)[:300]
    text = (body_text if body_text is not None else getattr(response, "text", "") or "").strip()
    return text[:300] or "HTTP 429"


def probe_providers(keys: dict[str, str], timeout: float = 12.0) -> list[dict]:
    """Live-check every configured OSINT provider with a benign indicator.

    Returns one dict per provider: {"provider", "status", "detail"} where status
    is one of the PROBE_RESULT_* constants. 401/403 → invalid_key, 429 →
    rate_limited (include any plan/message text from the body in detail),
    2xx → ok, network errors → unreachable, missing key → no_key.

    Probes bypass the OSINT cache (must be live) and run independently — one
    provider failing never stops the others.
    """
    probes: list[tuple[str, str, str, str, dict | None, dict | None]] = []
    seen: set[str] = set()
    for provider_defs, indicator in ((_IP_PROVIDERS, _PROBE_IP), (_DOMAIN_PROVIDERS, _PROBE_DOMAIN)):
        for result_key, _cache_prov, key_name, url_tpl, hdr_tpl, param_tpl in provider_defs:
            if result_key in seen:
                continue  # vt appears in both IP and domain defs — probe once
            seen.add(result_key)
            probes.append((result_key, indicator, key_name, url_tpl, hdr_tpl, param_tpl))

    results: list[dict] = []
    session = _get_session()
    for result_key, indicator, key_name, url_tpl, hdr_tpl, param_tpl in probes:
        provider = _PROVIDER_DISPLAY_NAMES.get(result_key, result_key)
        api_key = (keys or {}).get(key_name) or ""
        if not api_key:
            results.append({"provider": provider, "status": PROBE_RESULT_NO_KEY, "detail": "no API key configured"})
            continue

        url = url_tpl.replace("{indicator}", quote(indicator, safe=""))
        headers = {
            k: (api_key if v == "__KEY__" else v.replace("{indicator}", indicator)) if isinstance(v, str) else v
            for k, v in (hdr_tpl or {}).items()
        }
        params = {
            k: (api_key if v == "__KEY__" else v.replace("{indicator}", indicator)) if isinstance(v, str) else v
            for k, v in (param_tpl or {}).items()
        }

        try:
            resp = session.get(
                url, headers=headers or None, params=params or None, timeout=timeout, allow_redirects=False
            )
        except Exception as e:
            detail = redact_secrets(str(e), _credential_values(headers, params, extra=[api_key]))[:300]
            results.append({"provider": provider, "status": PROBE_RESULT_UNREACHABLE, "detail": detail})
            continue

        code = getattr(resp, "status_code", 0)
        if 200 <= code < 300:
            results.append({"provider": provider, "status": PROBE_RESULT_OK, "detail": f"HTTP {code}"})
        elif code in (401, 403):
            results.append({"provider": provider, "status": PROBE_RESULT_INVALID_KEY, "detail": f"HTTP {code}"})
        elif code == 429:
            detail = redact_secrets(
                _rate_limit_detail(resp),
                _credential_values(headers, params, extra=[api_key]),
            )
            results.append({"provider": provider, "status": PROBE_RESULT_RATE_LIMITED, "detail": detail})
        else:
            results.append({"provider": provider, "status": PROBE_RESULT_UNREACHABLE, "detail": f"HTTP {code}"})

    return results


def _query_single_provider_task(
    indicator: str,
    safe_indicator: str,
    result_key: str,
    cache_prov: str,
    key_name: str,
    url_tpl: str,
    hdr_tpl: dict | None,
    param_tpl: dict | None,
    keys: dict[str, str],
    guard: ProviderGuard | None = None,
) -> tuple[str, dict | None, bool]:
    """Query a single provider — designed to run inside a thread pool."""
    url = url_tpl.replace("{indicator}", safe_indicator)
    headers = {k: v.replace("{indicator}", indicator) if isinstance(v, str) else v for k, v in (hdr_tpl or {}).items()}
    params = {k: v.replace("{indicator}", indicator) if isinstance(v, str) else v for k, v in (param_tpl or {}).items()}
    result, cached = _query_provider(
        indicator,
        cache_prov,
        key_name,
        keys,
        url,
        headers=headers,
        params=params,
        guard=guard,
        guard_name=result_key,
    )
    return result_key, result, cached


def _query_providers(
    indicator: str,
    provider_defs: list,
    keys: dict[str, str],
    guard: ProviderGuard | None = None,
) -> tuple[dict, int]:
    """Run all configured providers for an indicator in parallel."""
    # URL-encode the indicator to prevent SSRF / injection via crafted values
    safe_indicator = quote(indicator, safe="")

    obj: dict[str, Any] = {}
    cache_hits = 0

    # Query providers concurrently using a thread pool
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(len(provider_defs), 1)) as executor:
        futures = {
            executor.submit(
                _query_single_provider_task,
                indicator,
                safe_indicator,
                result_key,
                cache_prov,
                key_name,
                url_tpl,
                hdr_tpl,
                param_tpl,
                keys,
                guard,
            ): result_key
            for result_key, cache_prov, key_name, url_tpl, hdr_tpl, param_tpl in provider_defs
        }
        for future in concurrent.futures.as_completed(futures):
            try:
                rkey, result, cached = future.result()
                if result is not None:
                    obj[rkey] = result
                    if cached:
                        cache_hits += 1
            except Exception as e:
                name = futures[future]
                logger.warning(
                    "Provider %s failed for %s: %s",
                    name,
                    indicator,
                    redact_secrets(
                        str(e), _credential_values(extra=keys.values() if isinstance(keys, Mapping) else ())
                    ),
                )

    return obj, cache_hits


def flagged_domains_from_dns(dns_analysis: Mapping[str, Any] | None) -> list[str]:
    """Domains the DNS analysis stage flagged (DGA, tunneling, fast flux), best first.

    Args:
        dns_analysis: The ``analyze_dns`` result dict (or None).

    Returns:
        De-duplicated lower-cased domains, ordered by detection score within each
        detector, DGA first.
    """
    if not isinstance(dns_analysis, Mapping):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for key in ("dga_detections", "tunneling_detections", "fast_flux_detections"):
        rows = dns_analysis.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            domain = row.get("domain") if isinstance(row, Mapping) else None
            if isinstance(domain, str) and domain.strip():
                d = domain.strip().lower().rstrip(".")
                if d not in seen:
                    seen.add(d)
                    out.append(d)
    return out


def prioritize_domains(domains: Iterable[str], flagged: Iterable[str]) -> list[str]:
    """Order ``domains`` so flagged ones are enriched before the domain cap applies.

    Exact matches of a flagged domain come first, then subdomains of a flagged
    domain (tunneling is reported per base domain), then everything else. Order
    within each tier follows the input, so the result is deterministic.

    Args:
        domains: Candidate domains.
        flagged: Domains flagged by DNS analysis.

    Returns:
        The same domains, reordered.
    """
    flagged_set = {str(f).strip().lower().rstrip(".") for f in flagged if isinstance(f, str) and f.strip()}
    doms = list(domains)
    if not flagged_set:
        return doms
    suffixes = tuple("." + f for f in flagged_set)

    def tier(domain: Any) -> int:
        d = str(domain).strip().lower().rstrip(".")
        if d in flagged_set:
            return 0
        return 1 if d.endswith(suffixes) else 2

    return sorted(doms, key=tier)  # stable: preserves input order within a tier


def enrich(
    artifacts: dict[str, list],
    keys: dict[str, str],
    phase: PhaseHandle | None = None,
    throttle: float = 0.35,
    previous_results: dict[str, Any] | None = None,
    *,
    cache_enabled: bool | None = None,
    max_domains: int | None = None,
    priority_domains: Iterable[str] | None = None,
    dns_analysis: Mapping[str, Any] | None = None,
    deadline: JobDeadline | None = None,
    resolve_ptr: bool = True,
    on_request: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Enrich artifacts with OSINT data from configured providers.

    Args:
        artifacts: Dict with 'ips', 'domains', 'macs' lists.
        keys: API key mapping (provider -> key).
        phase: Optional progress tracker.
        throttle: Delay between API calls (seconds).
        previous_results: Prior OSINT results for deduplication in batch mode.
            IPs/domains already present here are skipped (reused as-is).
        cache_enabled: Use the response cache. None resolves the setting via
            :func:`resolve_cache_enabled` (Streamlit session when one exists,
            otherwise the saved config).
        max_domains: Cap on domains queried this run. None uses
            ``C.OSINT_MAX_DOMAINS_DEFAULT``; 0 or negative means no cap.
        priority_domains: Domains to enrich first (before the cap applies).
        dns_analysis: ``analyze_dns`` result; its flagged domains are added to
            ``priority_domains``.
        resolve_ptr: Whether to run this helper's unbounded PTR pass. Workers
            use their separate policy-gated, bounded pass instead.
        on_request: Optional request accounting callback for durable receipts.

    Returns:
        OSINT enrichment dict with 'ips', 'domains', 'ja3', 'macs'. Also carries
        'limits' (what the domain cap left out), 'provider_health' (providers that
        were throttled / disabled mid-run) and 'warnings' (human-readable notes).
    """
    if (phase and phase.should_skip()) or (deadline is not None and deadline.expired()):
        if phase:
            phase.done("OSINT skipped.")
        return {"ips": {}, "domains": {}, "ja3": {}}

    # Resolve the cache setting once, on the calling thread — provider pool
    # threads have no Streamlit context and must not re-derive it per query.
    use_cache = resolve_cache_enabled(cache_enabled)

    prev = previous_results or {}
    prev_ips = prev.get("ips") or {}
    prev_doms = prev.get("domains") or {}

    # Both address families: an IPv4-only filter silently dropped every IPv6 host.
    all_ips = [ip for ip in artifacts.get("ips", []) if is_public_ip(ip)]
    all_doms = [
        d for d in artifacts.get("domains", []) or [] if isinstance(d, str) and _validate_domain(d.removesuffix("."))
    ]

    # Deduplicate: skip indicators already enriched in a previous batch run
    new_ips = [ip for ip in all_ips if ip not in prev_ips]
    new_doms = [d for d in all_doms if d not in prev_doms]
    dedup_ip = len(all_ips) - len(new_ips)
    dedup_dom = len(all_doms) - len(new_doms)
    if dedup_ip or dedup_dom:
        logger.info(
            "OSINT dedup: skipping %d IPs and %d domains already enriched",
            dedup_ip,
            dedup_dom,
        )

    # Domain cap. `osint_top_n` only ever bounded IPs, so a DNS-heavy capture could
    # queue thousands of domain lookups. Flagged domains go first so the cap drops
    # the least interesting ones.
    flagged = [*(priority_domains or []), *flagged_domains_from_dns(dns_analysis)]
    new_doms = prioritize_domains(new_doms, flagged)
    domain_cap = C.OSINT_MAX_DOMAINS_DEFAULT if max_domains is None else int(max_domains)
    domains_total = len(new_doms)
    if domain_cap > 0 and domains_total > domain_cap:
        new_doms = new_doms[:domain_cap]
        logger.warning("OSINT domain cap: querying %d of %d domains", len(new_doms), domains_total)

    ips = new_ips
    doms = new_doms
    total = len(ips) + len(doms)
    done = 0
    guard = ProviderGuard(
        should_skip=phase.should_skip if phase else None,
        deadline=deadline,
        on_request=on_request,
        cache_enabled=use_cache,
    )

    # Start with previous results so deduped indicators are preserved
    res: dict[str, Any] = {"ips": dict(prev_ips), "domains": dict(prev_doms), "ja3": {}}

    def tick(msg):
        nonlocal done
        done += 1
        if phase and total > 0:
            phase.set(10 + int((done / total) * 80), msg)

    if phase:
        phase.set(5, f"Querying {len(ips)} IPs and {len(doms)} domains…")

    for ip in ips:
        if guard.skip_requested():
            break

        calls_before = guard.network_calls
        obj, cache_hits = _query_providers(ip, _IP_PROVIDERS, keys, guard=guard)

        # Reverse DNS (not cached - fast local operation)
        ptr = resolve_ip(ip) if resolve_ptr and not guard.skip_requested() else None
        if ptr:
            obj["ptr"] = ptr

        # GeoIP (City/Country)
        geo = GeoIP.lookup(ip)
        if geo:
            obj["city"] = geo.get("city")
            obj["country"] = geo.get("country")

        res["ips"][ip] = obj
        cache_status = f" (cached: {cache_hits})" if cache_hits > 0 else ""
        tick(f"OSINT IP {ip}{cache_status}")

        # Only throttle if we made actual API calls
        if cache_hits == 0 and guard.network_calls > calls_before:
            time.sleep(min(throttle, deadline.remaining_seconds()) if deadline is not None else throttle)

    for dom in doms:
        if guard.skip_requested():
            break

        calls_before = guard.network_calls
        obj, cache_hits = _query_providers(dom, _DOMAIN_PROVIDERS, keys, guard=guard)

        res["domains"][dom] = obj
        cache_status = f" (cached: {cache_hits})" if cache_hits > 0 else ""
        tick(f"OSINT domain {dom}{cache_status}")

        # Only throttle if we made actual API calls
        if cache_hits == 0 and guard.network_calls > calls_before:
            time.sleep(min(throttle, deadline.remaining_seconds()) if deadline is not None else throttle)

    # MAC Manufacturer Lookup
    macs = artifacts.get("macs", [])
    if macs:
        res["macs"] = {}
        for mac in macs:
            res["macs"][mac] = {"manufacturer": get_mac_manufacturer(mac)}

    # Coverage accounting — never let a cap or a tripped breaker be silent.
    run_warnings: list[str] = []
    domains_skipped = domains_total - len(doms)
    res["limits"] = {
        "domain_cap": domain_cap if domain_cap > 0 else None,
        "domains_total": domains_total,
        "domains_queried": len(doms),
        "domains_skipped": domains_skipped,
    }
    if domains_skipped:
        run_warnings.append(f"Domain cap reached: queried {len(doms)} of {domains_total} domains.")
    health = guard.snapshot()
    res["provider_health"] = health
    for name, info in health.items():
        display = _PROVIDER_DISPLAY_NAMES.get(name, name)
        if info["circuit_open"]:
            run_warnings.append(
                f"{display} disabled for the rest of the run ({info['reason']}); {info['skipped']} lookup(s) skipped."
            )
        elif info["rate_limited"] or info["server_errors"]:
            run_warnings.append(
                f"{display}: {info['rate_limited']} rate-limited and {info['server_errors']} server-error lookup(s)."
            )
    res["warnings"] = run_warnings
    res["request_counts"] = guard.request_counts()

    if phase:
        phase.done("OSINT enrichment complete." if not phase.should_skip() else "OSINT skipped.")
    return res


def get_mac_manufacturer(mac: str) -> str:
    """Simple MAC manufacturer lookup based on OUI."""
    if not mac or ":" not in mac:
        return "Unknown"

    # Simple dictionary of some common OUIs
    COMMON_OUIS = {
        "00:05:5D": "D-Link",
        "00:0C:29": "VMware",
        "00:50:56": "VMware",
        "08:00:27": "VirtualBox",
        "00:15:5D": "Microsoft (Hyper-V)",
        "00:1C:42": "Parallels",
        "00:16:3E": "Xen",
        "00:25:90": "Supermicro",
        "00:1A:11": "Google",
        "3C:5A:B4": "Google",
        "00:03:FF": "Microsoft",
        "B8:27:EB": "Raspberry Pi",
        "DC:A6:32": "Raspberry Pi",
        "E4:5F:01": "Raspberry Pi",
    }

    oui = mac.upper()[:8]
    return COMMON_OUIS.get(oui, "Unknown")
