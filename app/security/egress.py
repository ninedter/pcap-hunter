"""Per-run policy for capture-derived network requests.

Endpoint classification is deliberately syntactic. Resolving a hostname to
decide whether it is local would itself disclose the capture run to DNS.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum
from urllib.parse import urlsplit


# Preserve str() and formatting of these enum members.
class EgressPolicy(str, Enum):  # noqa: UP042
    """Network destinations allowed during an analysis."""

    OFFLINE = "offline"
    INTEL_ONLY = "intel-only"
    FULL = "full"


# Preserve str() and formatting of these enum members.
class EgressKind(str, Enum):  # noqa: UP042
    """Network operation controlled by the policy."""

    RDNS = "rdns"
    OSINT = "osint"
    CLOUD_LLM = "cloud_llm"


class EgressDenied(ValueError):
    """A request is outside the effective egress policy."""


def new_egress_receipt(policy: EgressPolicy | str) -> dict:
    """Start run-local accounting without sharing mutable counts between jobs."""
    return {
        "policy": EgressPolicy(policy).value,
        "rdns": {"lookups": 0, "skipped": 0, "cache_hits": 0, "timeouts": 0},
        "osint_requests": {},
        "llm": {"provider": None, "endpoint_class": None, "attempted": False, "blocked": False},
    }


_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def allows(policy: EgressPolicy | str, kind: EgressKind) -> bool:
    """Decide whether a run may perform one class of outbound request.

    Raises:
        ValueError: An unknown policy. Callers must not silently widen it.
    """
    selected = EgressPolicy(policy)
    if kind == EgressKind.CLOUD_LLM:
        return selected == EgressPolicy.FULL
    if kind in (EgressKind.RDNS, EgressKind.OSINT):
        return selected in (EgressPolicy.INTEL_ONLY, EgressPolicy.FULL)
    raise ValueError(f"Unknown egress kind: {kind}")


def is_local_llm_endpoint(url: str) -> bool:
    """Recognize literal loopback, RFC1918/ULA, and Docker host endpoints.

    Arbitrary DNS names, link-local addresses, URL credentials, and non-HTTP
    schemes fail closed. No resolver is called.
    """
    try:
        parsed = urlsplit(str(url or "").strip())
        host = parsed.hostname
        _ = parsed.port  # reject malformed ports
    except ValueError:
        return False
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or any(ord(char) < 32 for char in str(url))
    ):
        return False
    if host.lower().rstrip(".") in {"localhost", "host.docker.internal"}:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or any(address in network for network in _PRIVATE_NETWORKS)


def llm_endpoint_class(provider: str, base_url: str, auth_mode: str = "api_key") -> str:
    """Classify the actual synthesis destination as ``local`` or ``cloud``."""
    if auth_mode == "subscription" or provider == "anthropic":
        return "cloud"
    if provider == "openai" and not base_url:
        return "cloud"
    return "local" if is_local_llm_endpoint(base_url) else "cloud"


def require_llm_egress(policy: EgressPolicy | str, provider: str, base_url: str, auth_mode: str = "api_key") -> str:
    """Return endpoint class or reject a disallowed cloud LLM request."""
    endpoint_class = llm_endpoint_class(provider, base_url, auth_mode)
    if endpoint_class == "cloud" and not allows(policy, EgressKind.CLOUD_LLM):
        raise EgressDenied(f"Cloud LLM requests are blocked by the {EgressPolicy(policy).value} egress policy")
    return endpoint_class


def require_intel_egress(policy: EgressPolicy, action: str) -> None:
    """Require at least Intel only for an operator-initiated action."""
    if not allows(policy, EgressKind.OSINT):
        raise EgressDenied(
            f"{action} are blocked by the offline egress policy. This action requires Intel only or Full egress."
        )


def require_llm_probe_egress(policy: EgressPolicy, provider: str, base_url: str, auth_mode: str = "api_key") -> None:
    """Require Intel only for local connection checks and Full for cloud checks."""
    require_intel_egress(policy, "LLM connection checks")
    try:
        require_llm_egress(policy, provider, base_url, auth_mode)
    except EgressDenied as exc:
        raise EgressDenied(f"{exc}. This action requires Full egress.") from exc


def policy_http_client(policy: EgressPolicy | str):
    """Build a report HTTP client that cannot redirect or proxy capture evidence.

    Request and response hooks also check the concrete URL rather than trusting
    only the configured base URL. A cloud redirect is rejected before any
    follow-up request can be sent.
    """
    import httpx

    selected = EgressPolicy(policy)

    def check_destination(url: str) -> None:
        if not allows(selected, EgressKind.CLOUD_LLM) and not is_local_llm_endpoint(url):
            raise EgressDenied(f"LLM destination is blocked by the {selected.value} egress policy")

    def check_request(request: httpx.Request) -> None:
        check_destination(str(request.url))

    def check_response(response: httpx.Response) -> None:
        location = response.headers.get("location")
        if 300 <= response.status_code < 400 and location:
            check_destination(str(response.request.url.join(location)))

    return httpx.Client(
        follow_redirects=False,
        trust_env=False,
        event_hooks={"request": [check_request], "response": [check_response]},
    )


def egress_denial(error: BaseException) -> EgressDenied | None:
    """Recover a policy denial wrapped by an LLM SDK connection exception."""
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        if isinstance(current, EgressDenied):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


def defang_report_text(text: str) -> str:
    """Render capture-derived report indicators as inert, readable text.

    The stored narrative stays verbatim for evidence and exports; this helper is
    used at the HTML rendering boundary. Explicit Markdown and HTML links are
    converted to text before URL/domain/IP replacement.
    """
    value = str(text or "")
    value = re.sub(
        r"(?m)^[ \t]*\[([^\[\]\r\n]+)\]:[ \t]*(\S+).*$",
        lambda match: f"{match.group(1)}: {match.group(2)}",
        value,
    )
    value = re.sub(
        r"(?<!!)\[([^\[\]\r\n]+)\]\(([^()\r\n]*)\)",
        lambda match: (
            f"{match.group(1)} ({match.group(2)})"
            if match.group(2).lower().startswith(("http://", "https://", "www."))
            else match.group(1)
        ),
        value,
        flags=re.IGNORECASE,
    )
    value = re.sub(r"</?a\b[^<>]*>", "", value, flags=re.IGNORECASE)
    value = re.sub(r"\bhttps://", "hxxps://", value, flags=re.IGNORECASE)
    value = re.sub(r"\bhttp://", "hxxp://", value, flags=re.IGNORECASE)
    value = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", lambda match: match.group().replace(".", "[.]"), value)
    value = re.sub(
        r"\b(?:[a-z0-9-]{1,63}+\.){1,126}[a-z]{2,63}\b",
        lambda match: match.group().replace(".", "[.]"),
        value,
        flags=re.IGNORECASE,
    )

    def defang_ipv6(match: re.Match[str]) -> str:
        candidate = match.group()
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            return candidate
        return candidate.replace(":", "[:]")

    value = re.sub(
        r"(?<![a-z0-9:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}(?![a-z0-9:])",
        defang_ipv6,
        value,
        flags=re.IGNORECASE,
    )
    return value


_MAX_NARRATIVE_CHARS = 65_536


def render_defanged_report(text: str, markdown_to_html) -> str:
    """Cap the displayed narrative and strip generated anchors for HTML and PDF."""
    value = defang_report_text(text[:_MAX_NARRATIVE_CHARS])
    rendered = re.sub(r"</?a\b[^<>]*>", "", markdown_to_html(value), flags=re.IGNORECASE)
    if len(text) > _MAX_NARRATIVE_CHARS:
        rendered += "<p>Narrative truncated for display at 65,536 characters.</p>"
    return rendered
