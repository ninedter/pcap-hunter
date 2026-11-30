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

import heapq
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
WARNING_HTTP_ANALYSIS_TRUNCATED = "http_analysis_truncated"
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
        yield dict(zip(columns, values, strict=False))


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


class _CappedFindings:
    """Keep a bounded list and count distinct identities across the input rows."""

    def __init__(self) -> None:
        self.identities: set[tuple[str, str, str]] = set()
        self.rows: list[dict[str, Any]] = []

    def add(self, identity: tuple[str, str, str], record: dict[str, Any]) -> None:
        if identity in self.identities:
            return
        self.identities.add(identity)
        if len(self.rows) < MAX_HTTP_FINDINGS:
            self.rows.append(record)


def _cap_record(dimension: str, cap: int, population: int, retained: int) -> dict[str, Any] | None:
    dropped = population - retained
    if dropped <= 0:
        return None
    return {
        "dimension": dimension,
        "cap": cap,
        "population": population,
        "retained": retained,
        "dropped": dropped,
    }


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
        Alert counts include detected identities omitted from the finding lists.
        POST series and rare UA detection can themselves be partial. ``truncated``
        and ``caps`` record any omissions, including timestamp loss within kept
        groups and UA observations beyond the number of tracked distinct agents.
    """
    ip_hosts = _CappedFindings()
    basic = _CappedFindings()
    suspicious = _CappedFindings()
    ua_counts: dict[str, int] = {}
    ua_examples: dict[str, dict[str, Any]] = {}
    untracked_ua_observations = 0
    total_requests = 0
    post_groups: dict[tuple[str, str, str, str], tuple[str, list[tuple[float, int, str]]]] = {}
    post_counts: dict[tuple[str, str, str, str], int] = {}
    omitted_post_groups: set[tuple[str, str, str, str]] = set()

    for row in _iter_rows(http_log):
        src = _endpoint(row, "id.orig_h")
        dst = _endpoint(row, "id.resp_h")
        host = _text(row.get("host"))
        stamp = parse_zeek_timestamp(row.get("ts"))
        uid = _text(row.get("uid"))
        ref = zeek_observation("zeek.http", uid=uid, ts=stamp, src=src, dst=dst)
        evidence = {"evidence": [ref]} if ref else {}
        request_ref = {"uid": uid, "host": host, "uri": _text(row.get("uri")), **evidence}
        total_requests += 1
        if host_is_ip_literal(host):
            ip_hosts.add(
                (src, dst, host.lower()),
                {
                    "src": src,
                    "dst": dst,
                    "host": host,
                    "uid": uid,
                    "method": _text(row.get("method")).upper(),
                    "uri": _text(row.get("uri")),
                    **evidence,
                },
            )

        # Key presence, not truthiness: an empty parsed username is still Basic.
        if "username" in row and _username_present(row.get("username")):
            basic.add(
                (src, dst, host.lower()),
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
                },
            )

        agent = _text(row.get("user_agent"))
        if agent in ua_counts:
            ua_counts[agent] += 1
        elif len(ua_counts) < MAX_TRACKED_USER_AGENTS:
            ua_counts[agent] = 1
            ua_examples[agent] = {"src": src, "dst": dst, **request_ref}
        else:
            untracked_ua_observations += 1
        tool_reason = _ua_reason(agent, rare=False)
        if tool_reason:
            suspicious.add(
                (src, dst, agent.lower()),
                {"src": src, "dst": dst, "user_agent": agent, "reason": tool_reason, **request_ref},
            )

        if _text(row.get("method")).upper() == "POST" and stamp is not None:
            uri = _text(row.get("uri")) or "/"
            # Virtual hosts on the same IP are separate series. Keep the
            # first groups and the newest timestamps within each group.
            group = (src, dst, host.lower(), uri)
            if group not in post_groups:
                if len(post_groups) >= MAX_POST_GROUPS:
                    omitted_post_groups.add(group)
                    continue
                post_groups[group] = (host, [])
                post_counts[group] = 0
            post_counts[group] += 1
            stamps = post_groups[group][1]
            observation = (stamp, total_requests, uid)
            if len(stamps) < MAX_POST_TIMESTAMPS:
                heapq.heappush(stamps, observation)
            elif stamp > stamps[0][0]:
                heapq.heapreplace(stamps, observation)

    for record in suspicious.rows:
        record["count"] = ua_counts.get(record["user_agent"])  # Unknown if UA frequency tracking was capped.

    dominant = max(ua_counts.values()) if ua_counts else 0
    population = total_requests >= RARE_UA_MIN_REQUESTS and dominant >= RARE_UA_DOMINANT_COUNT
    rare_max_uses = profile.get("http_rare_user_agent_max_uses") if profile else 1
    if population:
        for agent, count in ua_counts.items():
            if not agent or count > rare_max_uses or _ua_reason(agent, rare=False):
                continue
            example = ua_examples[agent]
            suspicious.add(
                (example["src"], example["dst"], agent.lower()),
                {**example, "user_agent": agent, "reason": "rare", "count": count},
            )

    periodic: list[dict[str, Any]] = []
    for group, (host, stamps) in post_groups.items():
        src, dst, _, uri = group
        observations = sorted(stamps)
        ordered = [stamp for stamp, _, _ in observations]
        if len(ordered) < POST_MIN_SAMPLES:
            continue
        stats = periodicity_score(ordered)
        jitter = jitter_score(ordered)
        score = max(float(stats["score"]), float(jitter["jitter_score"]))
        if score <= POST_PERIOD_THRESHOLD:
            continue
        refs = (
            ref
            for stamp, _, uid in observations
            if (ref := zeek_observation("zeek.http", uid=uid, ts=stamp, src=src, dst=dst))
        )
        finding = {
            "src": src,
            "dst": dst,
            "host": host,
            "uri": uri,
            "score": round(score, 4),
            "count": post_counts[group],
            "mean_gap": stats["mean_gap"],
            "uid": "",
            **cap_observation_evidence(refs),
        }
        if len(ordered) < post_counts[group]:
            finding["sample_count"] = len(ordered)
            finding["evidence_sampled"] = True
        periodic.append(finding)
    periodic.sort(key=lambda item: item["score"], reverse=True)
    timestamp_population = sum(post_counts.values())
    retained_timestamps = sum(len(stamps) for _, stamps in post_groups.values())
    caps = [
        record
        for record in (
            _cap_record("ip_literal_hosts", MAX_HTTP_FINDINGS, len(ip_hosts.identities), len(ip_hosts.rows)),
            _cap_record("basic_auth", MAX_HTTP_FINDINGS, len(basic.identities), len(basic.rows)),
            _cap_record("suspicious_user_agents", MAX_HTTP_FINDINGS, len(suspicious.identities), len(suspicious.rows)),
            _cap_record("periodic_posts", MAX_HTTP_FINDINGS, len(periodic), min(len(periodic), MAX_HTTP_FINDINGS)),
            _cap_record("post_groups", MAX_POST_GROUPS, len(post_groups) + len(omitted_post_groups), len(post_groups)),
            _cap_record("post_timestamps", MAX_POST_TIMESTAMPS, timestamp_population, retained_timestamps),
            _cap_record(
                "untracked_user_agent_observations",
                MAX_TRACKED_USER_AGENTS,
                total_requests,
                total_requests - untracked_ua_observations,
            ),
        )
        if record is not None
    ]
    result = {
        "ip_literal_hosts": ip_hosts.rows,
        "suspicious_user_agents": suspicious.rows,
        "periodic_posts": periodic[:MAX_HTTP_FINDINGS],
        "basic_auth": basic.rows,
        "alerts": {
            "ip_literal_host_count": len(ip_hosts.identities),
            "suspicious_ua_count": len(suspicious.identities),
            "periodic_post_count": len(periodic),
            "basic_auth_count": len(basic.identities),
        },
        "truncated": bool(caps),
    }
    if caps:
        result["caps"] = caps
    return result
