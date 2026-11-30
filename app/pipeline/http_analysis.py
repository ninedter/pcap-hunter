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
from typing import Any

import pandas as pd

from app.pipeline.beacon import jitter_score, periodicity_score

# Same consumer gate as beacon correlation (score > 0.5). The web-port prior
# is intentionally not applied: it would hide the periodic posts this detector
# exists to report.
POST_PERIOD_THRESHOLD = 0.5
POST_MIN_SAMPLES = 4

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


def _rows(frame: pd.DataFrame | None) -> list[dict[str, Any]]:
    if frame is None or not isinstance(frame, pd.DataFrame) or frame.empty:
        return []
    return frame.to_dict("records")


def _endpoint(row: dict[str, Any], key: str) -> str:
    return _text(row.get(key)) or _text(row.get(key.replace(".", "_")))


def _ua_reason(user_agent: str, *, rare: bool) -> str:
    if not user_agent:
        return "empty"
    if _TOOL_UA.search(user_agent):
        return "tooling"
    if rare:
        return "rare"
    return ""


def analyze_http(http_log: pd.DataFrame | None) -> dict[str, Any]:
    """Run the four http.log detectors.

    Args:
        http_log: Parsed http.log, or None when Zeek did not write one.

    Returns:
        Finding lists (``ip_literal_hosts``, ``suspicious_user_agents``,
        ``periodic_posts``, ``basic_auth``) and an ``alerts`` count dict.
        Each list is de-duplicated on its corpus identity.
    """
    rows = _rows(http_log)
    ip_hosts: list[dict[str, Any]] = []
    seen_ip: set[tuple[str, str, str]] = set()
    basic: list[dict[str, Any]] = []
    seen_basic: set[tuple[str, str, str]] = set()
    ua_rows: list[tuple[str, str, str]] = []
    posts: dict[tuple[str, str, str], list[float]] = {}

    for row in rows:
        src = _endpoint(row, "id.orig_h")
        dst = _endpoint(row, "id.resp_h")
        host = _text(row.get("host"))
        if host_is_ip_literal(host):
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
                    }
                )

        username = _text(row.get("username"))
        if username:
            basic_key = (src, dst, host.lower())
            if basic_key not in seen_basic:
                seen_basic.add(basic_key)
                basic.append(
                    {
                        "src": src,
                        "dst": dst,
                        "host": host,
                        "username": username,
                        "uid": _text(row.get("uid")),
                        # Presence only. The secret is not copied out of the log.
                        "password_present": not _blank(row.get("password")),
                    }
                )

        ua_rows.append((src, dst, _text(row.get("user_agent"))))

        if _text(row.get("method")).upper() == "POST":
            uri = _text(row.get("uri")) or "/"
            ts = row.get("ts")
            if isinstance(ts, (int, float)) and not isinstance(ts, bool):
                posts.setdefault((src, dst, uri), []).append(float(ts))

    ua_counts: dict[str, int] = {}
    for _, _, agent in ua_rows:
        ua_counts[agent] = ua_counts.get(agent, 0) + 1
    total = len(ua_rows)
    dominant = max(ua_counts.values()) if ua_counts else 0
    population = total >= RARE_UA_MIN_REQUESTS and dominant >= RARE_UA_DOMINANT_COUNT

    suspicious: list[dict[str, Any]] = []
    seen_ua: set[tuple[str, str, str]] = set()
    for src, dst, agent in ua_rows:
        rare = population and agent and ua_counts.get(agent, 0) == 1
        reason = _ua_reason(agent, rare=rare)
        if not reason:
            continue
        identity = (src, dst, agent.lower())
        if identity in seen_ua:
            continue
        seen_ua.add(identity)
        suspicious.append(
            {
                "src": src,
                "dst": dst,
                "user_agent": agent,
                "reason": reason,
                "count": ua_counts.get(agent, 0),
            }
        )

    periodic: list[dict[str, Any]] = []
    for (src, dst, uri), stamps in posts.items():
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
                "uri": uri,
                "score": round(score, 4),
                "count": len(ordered),
                "mean_gap": stats["mean_gap"],
                "uid": "",
            }
        )
    periodic.sort(key=lambda item: item["score"], reverse=True)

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
