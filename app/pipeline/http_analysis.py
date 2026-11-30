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


class _Cap:
    """Bound a finding list without hiding how many identities were seen.

    While the population fits, records stay in arrival order. Past ``cap``,
    the retained set is the highest severity and then the most recent.
    ``track_all`` remembers every identity so a repeat is not a new item.
    Leave it off when one row can be its own identity (unique User-Agents):
    storing every key would undo the memory bound.
    """

    def __init__(self, cap: int, *, track_all: bool) -> None:
        self.cap = cap
        self.track_all = track_all
        self.seen: set[Any] = set()
        self.order: list[Any] = []
        self.rows: dict[Any, dict] = {}
        self.rank: dict[Any, tuple[int, float]] = {}
        self.population = 0
        self.overflowed = False

    def _evict_worst(self) -> None:
        worst = min(self.rows, key=lambda key: self.rank[key])
        del self.rows[worst]
        del self.rank[worst]

    def add(self, identity: Any, record: dict, *, severity: int, ts: float) -> None:
        rank = (severity, ts)
        known = (self.track_all and identity in self.seen) or (not self.track_all and identity in self.rows)
        if known:
            if identity in self.rank and rank > self.rank[identity]:
                self.rank[identity] = rank
            elif identity not in self.rows and self.rows and rank > min(self.rank.values()):
                self._evict_worst()
                self.rows[identity] = record
                self.rank[identity] = rank
            return
        if self.track_all:
            self.seen.add(identity)
        elif identity in self.rows:
            return
        self.population += 1
        self.rows[identity] = record
        self.rank[identity] = rank
        self.order.append(identity)
        if len(self.rows) > self.cap:
            self.overflowed = True
            self._evict_worst()

    def records(self) -> list[dict]:
        if not self.overflowed:
            return [self.rows[key] for key in self.order if key in self.rows]
        ranked = sorted(self.rows, key=lambda key: self.rank[key], reverse=True)
        return [self.rows[key] for key in ranked]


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


def _remember_post(
    group: tuple[str, str, str, str],
    stamp: float,
    host: str,
    *,
    seen: set[tuple[str, str, str, str]],
    heaps: dict[tuple[str, str, str, str], list[float]],
    counts: dict[tuple[str, str, str, str], int],
    hosts: dict[tuple[str, str, str, str], str],
    last: dict[tuple[str, str, str, str], float],
) -> None:
    """Keep the most recent post groups and the newest timestamps in each."""

    def drop_oldest() -> None:
        oldest = min(heaps, key=lambda key: last[key])
        del heaps[oldest]
        del counts[oldest]
        del hosts[oldest]
        del last[oldest]

    if group not in seen:
        seen.add(group)
        if len(heaps) >= MAX_POST_GROUPS:
            if stamp < last[min(heaps, key=lambda key: last[key])]:
                return
            drop_oldest()
        heaps[group] = []
        counts[group] = 0
        hosts[group] = host
        last[group] = stamp
    elif group not in heaps:
        if not heaps or stamp < last[min(heaps, key=lambda key: last[key])]:
            return
        drop_oldest()
        heaps[group] = []
        counts[group] = 0
        hosts[group] = host
        last[group] = stamp
    counts[group] += 1
    if stamp > last[group]:
        last[group] = stamp
    bucket = heaps[group]
    if len(bucket) < MAX_POST_TIMESTAMPS:
        heapq.heappush(bucket, stamp)
    elif stamp > bucket[0]:
        heapq.heapreplace(bucket, stamp)


def analyze_http(http_log: pd.DataFrame | None, *, profile: DetectionProfile | None = None) -> dict[str, Any]:
    """Run the four http.log detectors.

    Args:
        http_log: Parsed http.log, or None when Zeek did not write one.
        profile: Optional tuning for the upper bound on rare User-Agent observations.

    Returns:
        Finding lists (``ip_literal_hosts``, ``suspicious_user_agents``,
        ``periodic_posts``, ``basic_auth``) and an ``alerts`` count dict.
        Alert counts are the populations before capping. When a cap drops
        items, ``caps`` records the dimension, the limit, and how many were
        dropped. Each retained list is de-duplicated on its corpus identity.
    """
    ip_hosts = _Cap(MAX_HTTP_FINDINGS, track_all=True)
    basic = _Cap(MAX_HTTP_FINDINGS, track_all=True)
    # Unique tooling agents can be one per row. Do not store every identity.
    suspicious = _Cap(MAX_HTTP_FINDINGS, track_all=False)
    ua_counts: dict[str, int] = {}
    ua_endpoints: dict[str, tuple[str, str]] = {}
    ua_requests: dict[str, dict[str, str]] = {}
    ua_last: dict[str, float] = {}
    untracked_user_agents = 0
    total_requests = 0
    post_seen: set[tuple[str, str, str, str]] = set()
    post_heaps: dict[tuple[str, str, str, str], list[float]] = {}
    post_counts: dict[tuple[str, str, str, str], int] = {}
    post_hosts: dict[tuple[str, str, str, str], str] = {}
    post_last: dict[tuple[str, str, str, str], float] = {}
    timestamp_population = 0

    for row in _iter_rows(http_log):
        src = _endpoint(row, "id.orig_h")
        dst = _endpoint(row, "id.resp_h")
        host = _text(row.get("host"))
        stamp = parse_zeek_timestamp(row.get("ts"))
        seen_at = stamp if stamp is not None else float("-inf")
        request_ref = {"uid": _text(row.get("uid")), "host": host, "uri": _text(row.get("uri"))}
        total_requests += 1
        if host_is_ip_literal(host):
            ip_hosts.add(
                (src, dst, host.lower()),
                {
                    "src": src,
                    "dst": dst,
                    "host": host,
                    "uid": _text(row.get("uid")),
                    "method": _text(row.get("method")).upper(),
                    "uri": _text(row.get("uri")),
                },
                severity=0,
                ts=seen_at,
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
                },
                severity=1,
                ts=seen_at,
            )

        agent = _text(row.get("user_agent"))
        if agent in ua_counts:
            ua_counts[agent] += 1
            if seen_at >= ua_last.get(agent, float("-inf")):
                ua_last[agent] = seen_at
        elif len(ua_counts) < MAX_TRACKED_USER_AGENTS:
            ua_counts[agent] = 1
            ua_endpoints[agent] = (src, dst)
            ua_requests[agent] = request_ref
            ua_last[agent] = seen_at
        else:
            untracked_user_agents += 1
        tool_reason = _ua_reason(agent, rare=False)
        if tool_reason:
            suspicious.add(
                (src, dst, agent.lower()),
                {
                    "src": src,
                    "dst": dst,
                    "user_agent": agent,
                    "reason": tool_reason,
                    "count": 0,
                    **request_ref,
                },
                severity=2,
                ts=seen_at,
            )

        if _text(row.get("method")).upper() == "POST" and stamp is not None:
            uri = _text(row.get("uri")) or "/"
            # Virtual hosts on one IP are different series. A missing Host stays
            # an explicit empty key so it is not merged into a named host.
            timestamp_population += 1
            _remember_post(
                (src, dst, host.lower(), uri),
                stamp,
                host,
                seen=post_seen,
                heaps=post_heaps,
                counts=post_counts,
                hosts=post_hosts,
                last=post_last,
            )

    for record in suspicious.rows.values():
        record["count"] = ua_counts.get(record["user_agent"], record["count"])

    dominant = max(ua_counts.values()) if ua_counts else 0
    population = total_requests >= RARE_UA_MIN_REQUESTS and dominant >= RARE_UA_DOMINANT_COUNT
    rare_max_uses = profile.get("http_rare_user_agent_max_uses") if profile else 1
    if population:
        for agent, count in ua_counts.items():
            if not agent or count > rare_max_uses or _ua_reason(agent, rare=False):
                continue
            src, dst = ua_endpoints.get(agent, ("", ""))
            suspicious.add(
                (src, dst, agent.lower()),
                {
                    "src": src,
                    "dst": dst,
                    "user_agent": agent,
                    "reason": "rare",
                    "count": count,
                    **ua_requests[agent],
                },
                severity=1,
                ts=ua_last.get(agent, float("-inf")),
            )

    periodic: list[dict[str, Any]] = []
    for (src, dst, host_key, uri), stamps in post_heaps.items():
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
                "count": post_counts.get((src, dst, host_key, uri), len(ordered)),
                "mean_gap": stats["mean_gap"],
                "uid": "",
                "_last_ts": post_last.get((src, dst, host_key, uri), ordered[-1]),
            }
        )
    periodic_population = len(periodic)
    if periodic_population > MAX_HTTP_FINDINGS:
        periodic.sort(key=lambda item: (item["score"], item["_last_ts"]), reverse=True)
        del periodic[MAX_HTTP_FINDINGS:]
    else:
        periodic.sort(key=lambda item: item["score"], reverse=True)
    for item in periodic:
        item.pop("_last_ts", None)

    ip_records = ip_hosts.records()
    basic_records = basic.records()
    suspicious_records = suspicious.records()
    retained_timestamps = sum(len(bucket) for bucket in post_heaps.values())
    caps = [
        record
        for record in (
            _cap_record("ip_literal_hosts", MAX_HTTP_FINDINGS, ip_hosts.population, len(ip_records)),
            _cap_record("basic_auth", MAX_HTTP_FINDINGS, basic.population, len(basic_records)),
            _cap_record("suspicious_user_agents", MAX_HTTP_FINDINGS, suspicious.population, len(suspicious_records)),
            _cap_record("periodic_posts", MAX_HTTP_FINDINGS, periodic_population, len(periodic)),
            _cap_record("post_groups", MAX_POST_GROUPS, len(post_seen), len(post_heaps)),
            _cap_record("post_timestamps", MAX_POST_TIMESTAMPS, timestamp_population, retained_timestamps),
            _cap_record(
                "tracked_user_agents",
                MAX_TRACKED_USER_AGENTS,
                len(ua_counts) + untracked_user_agents,
                len(ua_counts),
            ),
        )
        if record is not None
    ]
    result = {
        "ip_literal_hosts": ip_records,
        "suspicious_user_agents": suspicious_records,
        "periodic_posts": periodic,
        "basic_auth": basic_records,
        "alerts": {
            "ip_literal_host_count": ip_hosts.population,
            "suspicious_ua_count": suspicious.population,
            "periodic_post_count": periodic_population,
            "basic_auth_count": basic.population,
        },
    }
    if caps:
        result["caps"] = caps
    return result
