"""Detectors over Zeek http.log: cleartext HTTP that the other stages ignore.

Four findings:

* Host header is an IP literal (no name to pivot on).
* User-Agent is empty, a scripting or scanning tool, or a one-off in a capture
  that otherwise has a dominant agent.
* POST timestamps to one URI are periodic. The score is the beacon
  periodicity/jitter math without the web-port prior — these posts are the
  thing that prior was built to discount.
* HTTP Basic authentication. http.log exists only for cleartext HTTP, so any
  Basic credential Zeek parsed was on the wire in the clear. The password
  itself is never copied into the finding.
"""

from __future__ import annotations

import ipaddress
import math
import re
from typing import TYPE_CHECKING, Any

import pandas as pd

from app.pipeline.beacon import jitter_score, periodicity_score
from app.pipeline.zeek import parse_zeek_timestamp
from app.services.lineage import cap_observation_evidence, zeek_observation

if TYPE_CHECKING:
    from app.detectors.profiles import DetectionProfile

# Same consumer gate as beacon correlation (score > 0.5). The web-port prior
# is intentionally not applied: it would hide the periodic posts this detector
# exists to report.
POST_PERIOD_THRESHOLD = 0.5
POST_MIN_SAMPLES = 4

# Retained findings are what correlation and the saved analysis keep. Caps
# stop a 200k-row log from storing one finding per destination or agent.
MAX_HTTP_FINDINGS = 200
MAX_POST_GROUPS = 4096
MAX_POST_TIMESTAMPS = 256
MAX_TRACKED_USER_AGENTS = 4096

_HTTP_COLUMNS = (
    "ts",
    "uid",
    "id.orig_h",
    "id.resp_h",
    "id_orig_h",
    "id_resp_h",
    "method",
    "host",
    "uri",
    "user_agent",
    "username",
    "password",
    "status_code",
)

# A capture this small has no population against which a UA can be "rare".
RARE_UA_MIN_REQUESTS = 20
# At least one agent must be common, otherwise every unique browser string
# in a mixed capture would be flagged.
RARE_UA_DOMINANT_COUNT = 5

_TOOL_UA = re.compile(
    r"(curl/|wget/|python-requests|python-urllib|aiohttp/|go-http-client|"
    r"libwww-perl|scrapy|sqlmap|nikto|nmap scanning|masscan|zgrab|httpie/|"
    r"okhttp/|powershell|winhttp)",
    re.IGNORECASE,
)


def host_is_ip_literal(host: str) -> bool:
    """Return True when an HTTP Host header is an address rather than a name.

    Args:
        host: Host header value, possibly with a port or IPv6 brackets.

    Returns:
        True for IPv4 and IPv6 literals, including bracketed IPv6.
    """
    text = str(host or "").strip().rstrip(".")
    if not text or text in {"-", "(empty)"}:
        return False
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0]
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _blank(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, float) and math.isnan(value):
        return True
    return isinstance(value, str) and value.strip() in {"", "-", "(empty)"}


def _text(value: Any) -> str:
    if _blank(value):
        return ""
    return str(value).strip()


def _iter_rows(frame: pd.DataFrame | None):
    """Yield the columns these detectors read, without copying the whole log."""
    if frame is None or not isinstance(frame, pd.DataFrame) or frame.empty:
        return
    columns = [name for name in _HTTP_COLUMNS if name in frame.columns]
    if not columns:
        return
    subset = frame.loc[:, columns]
    for values in subset.itertuples(index=False, name=None):
        yield dict(zip(columns, values))


def _endpoint(row: dict[str, Any], key: str) -> str:
    return _text(row.get(key)) or _text(row.get(key.replace(".", "_")))


def _username_present(value: Any) -> bool:
    """True when Zeek parsed a Basic username, including an empty one.

    A missing JSON key and a TSV unset ``-`` are not a credential. ``""`` is:
    Zeek emits that for ``Authorization: Basic`` with an empty user.
    """
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, float) and math.isnan(value):
        return False
    if not isinstance(value, str):
        return False
    # Zeek TSV uses "-" for an unset optional field. "(empty)" is a present
    # empty string, which is what an empty Basic username looks like in ASCII
    # logs. A missing JSON key never reaches this function.
    return value.strip() != "-"


def _ua_reason(user_agent: str, *, rare: bool) -> str:
    if not user_agent:
        return "empty"
    if _TOOL_UA.search(user_agent):
        return "tooling"
    if rare:
        return "rare"
    return ""


def analyze_http(http_log: pd.DataFrame | None, *, profile: DetectionProfile | None = None) -> dict[str, Any]:
    """Run the four http.log detectors.

    Args:
        http_log: Parsed http.log, or None when Zeek did not write one.
        profile: Optional tuning for the upper bound on rare User-Agent observations.

    Returns:
        Finding lists (``ip_literal_hosts``, ``suspicious_user_agents``,
        ``periodic_posts``, ``basic_auth``) and an ``alerts`` count dict.
        Each list is de-duplicated on its corpus identity and capped.
    """
    ip_hosts: list[dict[str, Any]] = []
    seen_ip: set[tuple[str, str, str]] = set()
    basic: list[dict[str, Any]] = []
    seen_basic: set[tuple[str, str, str]] = set()
    ua_counts: dict[str, int] = {}
    ua_endpoints: dict[str, tuple[str, str]] = {}
    tool_ids: dict[tuple[str, str, str], dict[str, Any]] = {}
    ua_requests: dict[str, dict[str, Any]] = {}
    total_requests = 0
    posts: dict[tuple[str, str, str, str], list[float]] = {}
    post_hosts: dict[tuple[str, str, str, str], str] = {}
    post_evidence: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    for row in _iter_rows(http_log):
        src = _endpoint(row, "id.orig_h")
        dst = _endpoint(row, "id.resp_h")
        host = _text(row.get("host"))
        request_ref = {"uid": _text(row.get("uid")), "host": host, "uri": _text(row.get("uri"))}
        stamp = parse_zeek_timestamp(row.get("ts"))
        ref = zeek_observation("zeek.http", uid=request_ref["uid"], ts=stamp, src=src, dst=dst)
        evidence = {"evidence": [ref]} if ref else {}
        request_ref.update(evidence)
        total_requests += 1
        if host_is_ip_literal(host) and len(ip_hosts) < MAX_HTTP_FINDINGS:
            identity = (src, dst, host.lower())
            if identity not in seen_ip:
                seen_ip.add(identity)
                ip_hosts.append(
                    {
                        "src": src,
                        "dst": dst,
                        "host": host,
                        "uid": _text(row.get("uid")),
                        "method": _text(row.get("method")).upper(),
                        "uri": _text(row.get("uri")),
                        **evidence,
                    }
                )

        # Key presence, not truthiness: an empty parsed username is still Basic.
        if "username" in row and _username_present(row.get("username")) and len(basic) < MAX_HTTP_FINDINGS:
            basic_key = (src, dst, host.lower())
            if basic_key not in seen_basic:
                seen_basic.add(basic_key)
                basic.append(
                    {
                        "src": src,
                        "dst": dst,
                        "host": host,
                        "username": "" if _blank(row.get("username")) else _text(row.get("username")),
                        "uid": request_ref["uid"],
                        "uri": request_ref["uri"],
                        # Presence only. The secret is not copied out of the log.
                        "password_present": not _blank(row.get("password")),
                        **evidence,
                    }
                )

        agent = _text(row.get("user_agent"))
        if agent in ua_counts or len(ua_counts) < MAX_TRACKED_USER_AGENTS:
            ua_counts[agent] = ua_counts.get(agent, 0) + 1
            ua_endpoints.setdefault(agent, (src, dst))
            ua_requests.setdefault(agent, request_ref)
        if _ua_reason(agent, rare=False) and len(tool_ids) < MAX_HTTP_FINDINGS:
            tool_identity = (src, dst, agent)
            tool_ids.setdefault(tool_identity, request_ref)

        if _text(row.get("method")).upper() == "POST":
            uri = _text(row.get("uri")) or "/"
            # Virtual hosts on one IP are different series. A missing Host stays
            # an explicit empty key so it is not merged into a named host.
            group = (src, dst, host.lower(), uri)
            if stamp is None:
                continue
            bucket = posts.get(group)
            if bucket is None:
                if len(posts) >= MAX_POST_GROUPS:
                    continue
                posts[group] = [stamp]
                post_hosts[group] = host
            elif len(bucket) < MAX_POST_TIMESTAMPS:
                bucket.append(stamp)
            else:
                continue
            if ref:
                sample = post_evidence.setdefault(group, {})
                if not sample.get("evidence_sampled"):
                    sample.update(cap_observation_evidence([*sample.get("evidence", []), ref]))

    dominant = max(ua_counts.values()) if ua_counts else 0
    population = total_requests >= RARE_UA_MIN_REQUESTS and dominant >= RARE_UA_DOMINANT_COUNT

    suspicious: list[dict[str, Any]] = []
    seen_ua: set[tuple[str, str, str]] = set()
    for (src, dst, agent), request_ref in tool_ids.items():
        identity = (src, dst, agent.lower())
        if identity in seen_ua:
            continue
        seen_ua.add(identity)
        suspicious.append(
            {
                "src": src,
                "dst": dst,
                "user_agent": agent,
                "reason": _ua_reason(agent, rare=False),
                "count": ua_counts.get(agent, 0),
                **request_ref,
            }
        )
    rare_max_uses = profile.get("http_rare_user_agent_max_uses") if profile else 1
    if population and len(suspicious) < MAX_HTTP_FINDINGS:
        for agent, count in ua_counts.items():
            if len(suspicious) >= MAX_HTTP_FINDINGS:
                break
            if not agent or count > rare_max_uses or _ua_reason(agent, rare=False):
                continue
            src, dst = ua_endpoints.get(agent, ("", ""))
            identity = (src, dst, agent.lower())
            if identity in seen_ua:
                continue
            seen_ua.add(identity)
            suspicious.append(
                {
                    "src": src,
                    "dst": dst,
                    "user_agent": agent,
                    "reason": "rare",
                    "count": count,
                    **ua_requests[agent],
                }
            )

    periodic: list[dict[str, Any]] = []
    for (src, dst, host_key, uri), stamps in posts.items():
        ordered = sorted(stamps)
        if len(ordered) < POST_MIN_SAMPLES:
            continue
        stats = periodicity_score(ordered)
        jitter = jitter_score(ordered)
        score = max(float(stats["score"]), float(jitter["jitter_score"]))
        if score <= POST_PERIOD_THRESHOLD:
            continue
        periodic.append(
            {
                "src": src,
                "dst": dst,
                "host": post_hosts.get((src, dst, host_key, uri), host_key),
                "uri": uri,
                "score": round(score, 4),
                "count": len(ordered),
                "mean_gap": stats["mean_gap"],
                "uid": "",
                **post_evidence.get((src, dst, host_key, uri), {}),
            }
        )
    periodic.sort(key=lambda item: item["score"], reverse=True)
    del periodic[MAX_HTTP_FINDINGS:]

    return {
        "ip_literal_hosts": ip_hosts,
        "suspicious_user_agents": suspicious,
        "periodic_posts": periodic,
        "basic_auth": basic,
        "alerts": {
            "ip_literal_host_count": len(ip_hosts),
            "suspicious_ua_count": len(suspicious),
            "periodic_post_count": len(periodic),
            "basic_auth_count": len(basic),
        },
    }
