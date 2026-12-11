"""http.log detectors: IP Host, user agents, periodic POSTs, cleartext Basic auth."""

from __future__ import annotations

import pandas as pd

from app.pipeline.http_analysis import analyze_http, host_is_ip_literal


def _row(**overrides) -> dict:
    base = {
        "ts": 1_700_000_000.0,
        "uid": "C0",
        "id.orig_h": "10.1.0.5",
        "id.resp_h": "93.184.216.34",
        "method": "GET",
        "host": "www.service.test",
        "uri": "/",
        "user_agent": "Mozilla/5.0 (compatible; SyntheticBrowser/1.0)",
        "status_code": 200,
    }
    base.update(overrides)
    return base


def test_host_literal_recognizes_ipv4_with_port_and_bracketed_ipv6():
    assert host_is_ip_literal("93.184.216.34")
    assert host_is_ip_literal("93.184.216.34:8080")
    assert host_is_ip_literal("[2001:db8::10]")
    assert not host_is_ip_literal("www.service.test")
    assert not host_is_ip_literal("")
    assert not host_is_ip_literal("-")


def test_ip_literal_host_tooling_ua_periodic_post_and_basic_auth():
    browser = [_row(ts=1_700_000_000.0 + i, uid=f"B{i}", uri=f"/page{i}") for i in range(21)]
    posts = [
        _row(
            ts=1_700_000_100.0 + i * 60,
            uid=f"P{i}",
            method="POST",
            host="93.184.216.34",
            uri="/gate",
            user_agent="curl/8.5.0",
        )
        for i in range(8)
    ]
    rare_and_literal = _row(
        ts=1_700_000_900.0,
        uid="R1",
        host="198.51.100.10",
        user_agent="curl/8.5.0",
        uri="/once",
        **{"id.resp_h": "198.51.100.10"},
    )
    basic = _row(
        ts=1_700_001_000.0,
        uid="A1",
        host="login.service.test",
        username="example-user",
        password="do-not-copy",
        uri="/session",
        **{"id.resp_h": "151.101.1.69"},
    )
    # A second basic-auth row to the same host must collapse.
    basic_dup = dict(basic, uid="A2", ts=1_700_001_001.0)

    result = analyze_http(pd.DataFrame([*browser, *posts, rare_and_literal, basic, basic_dup]))

    assert {(row["src"], row["dst"], row["host"]) for row in result["ip_literal_hosts"]} == {
        ("10.1.0.5", "93.184.216.34", "93.184.216.34"),
        ("10.1.0.5", "198.51.100.10", "198.51.100.10"),
    }
    reasons = {(row["dst"], row["user_agent"], row["reason"]) for row in result["suspicious_user_agents"]}
    assert ("93.184.216.34", "curl/8.5.0", "tooling") in reasons
    assert ("198.51.100.10", "curl/8.5.0", "tooling") in reasons
    assert all(
        row["user_agent"] != "Mozilla/5.0 (compatible; SyntheticBrowser/1.0)"
        for row in result["suspicious_user_agents"]
    )
    assert len(result["periodic_posts"]) == 1
    post = result["periodic_posts"][0]
    assert (post["src"], post["dst"], post["uri"]) == ("10.1.0.5", "93.184.216.34", "/gate")
    assert post["score"] > 0.5
    assert len(result["basic_auth"]) == 1
    assert result["basic_auth"][0]["username"] == "example-user"
    assert result["basic_auth"][0]["host"] == "login.service.test"
    assert "do-not-copy" not in str(result["basic_auth"])
    assert result["basic_auth"][0]["password_present"] is True


def test_rare_user_agent_requires_a_dominant_population():
    rows = [_row(ts=float(i), uid=f"U{i}", user_agent="Mozilla/5.0") for i in range(20)]
    rows.append(_row(ts=21.0, uid="U21", user_agent="OneOffClient/1.0"))
    result = analyze_http(pd.DataFrame(rows))
    rare = result["suspicious_user_agents"]
    assert len(rare) == 1
    assert rare[0]["reason"] == "rare"
    assert rare[0]["user_agent"] == "OneOffClient/1.0"


def test_small_capture_does_not_treat_every_unique_agent_as_rare():
    rows = [
        _row(ts=1.0, user_agent="BrowserA/1.0"),
        _row(ts=2.0, user_agent="BrowserB/1.0"),
    ]
    assert analyze_http(pd.DataFrame(rows))["suspicious_user_agents"] == []


def test_empty_user_agent_is_suspicious_and_short_post_series_is_not():
    rows = [
        _row(ts=1_700_000_000.0, user_agent="-", method="POST", uri="/upload"),
        _row(ts=1_700_000_060.0, user_agent="", method="POST", uri="/upload"),
        _row(ts=1_700_000_120.0, user_agent="(empty)", method="POST", uri="/upload"),
    ]
    result = analyze_http(pd.DataFrame(rows))
    assert result["periodic_posts"] == []
    assert result["suspicious_user_agents"][0]["reason"] == "empty"
    assert result["suspicious_user_agents"][0]["user_agent"] == ""


def test_irregular_posts_stay_under_the_period_gate():
    stamps = [0.0, 1.0, 2.0, 80.0, 81.0, 400.0, 401.0, 900.0]
    rows = [_row(ts=1_700_000_000.0 + ts, uid=f"P{i}", method="POST", uri="/burst") for i, ts in enumerate(stamps)]
    assert analyze_http(pd.DataFrame(rows))["periodic_posts"] == []


def test_periodic_posts_do_not_merge_distinct_hosts_or_a_missing_host():
    """Eight alternating 60s POSTs to /sync are two short series, not one stream of eight."""
    epoch = 1_700_000_000.0
    alternating = []
    for index in range(8):
        host = "a.sync.test" if index % 2 == 0 else "b.sync.test"
        alternating.append(_row(ts=epoch + index * 60, uid=f"A{index}", method="POST", host=host, uri="/sync"))
    assert analyze_http(pd.DataFrame(alternating))["periodic_posts"] == []

    longer = []
    for index in range(12):
        host = "a.sync.test" if index % 2 == 0 else "b.sync.test"
        longer.append(_row(ts=epoch + index * 60, uid=f"L{index}", method="POST", host=host, uri="/sync"))
    posts = analyze_http(pd.DataFrame(longer))["periodic_posts"]
    assert sorted((row["host"], row["count"]) for row in posts) == [("a.sync.test", 6), ("b.sync.test", 6)]
    assert all(row["uri"] == "/sync" for row in posts)

    mixed = []
    for index in range(8):
        host = "-" if index % 2 == 0 else "sync.test"
        mixed.append(_row(ts=epoch + index * 60, uid=f"M{index}", method="POST", host=host, uri="/sync"))
    assert analyze_http(pd.DataFrame(mixed))["periodic_posts"] == []

    missing = [_row(ts=epoch + index * 60, uid=f"E{index}", method="POST", host="-", uri="/sync") for index in range(8)]
    empty_host = analyze_http(pd.DataFrame(missing))["periodic_posts"]
    assert len(empty_host) == 1
    assert empty_host[0]["host"] == ""
    assert empty_host[0]["count"] == 8

    folded = []
    for index in range(8):
        host = "Sync.TEST" if index % 2 == 0 else "sync.test"
        folded.append(_row(ts=epoch + index * 60, uid=f"F{index}", method="POST", host=host, uri="/sync"))
    folded_posts = analyze_http(pd.DataFrame(folded))["periodic_posts"]
    assert len(folded_posts) == 1
    assert folded_posts[0]["count"] == 8
    assert folded_posts[0]["host"].lower() == "sync.test"


def test_missing_log_is_empty():
    result = analyze_http(None)
    assert result["alerts"] == {
        "ip_literal_host_count": 0,
        "suspicious_ua_count": 0,
        "periodic_post_count": 0,
        "basic_auth_count": 0,
    }


def test_http_caps_report_populations_and_each_truncated_dimension(monkeypatch):
    import app.pipeline.http_analysis as http

    monkeypatch.setattr(http, "MAX_HTTP_FINDINGS", 2)
    monkeypatch.setattr(http, "MAX_POST_GROUPS", 3)
    monkeypatch.setattr(http, "MAX_POST_TIMESTAMPS", 8)
    monkeypatch.setattr(http, "MAX_TRACKED_USER_AGENTS", 2)
    rows = [
        {
            "ts": float(index * 60),
            "id.orig_h": "10.1.0.5",
            "id.resp_h": f"203.0.113.{group}",
            "method": "POST",
            "host": f"203.0.113.{group}",
            "uri": "/health",
            "user_agent": f"curl/8.5.{group}",
            "username": "",
        }
        for group in range(1, 5)
        for index in range(10)
    ]
    result = http.analyze_http(pd.DataFrame.from_records(rows))
    assert result["truncated"] is True
    assert result["alerts"] == {
        "ip_literal_host_count": 4,
        "suspicious_ua_count": 4,
        "periodic_post_count": 3,
        "basic_auth_count": 4,
    }
    assert {cap["dimension"]: cap["dropped"] for cap in result["caps"]} == {
        "ip_literal_hosts": 2,
        "basic_auth": 2,
        "suspicious_user_agents": 2,
        "periodic_posts": 1,
        "post_groups": 1,
        "post_timestamps": 6,
        "untracked_user_agent_observations": 20,
    }
    assert all(row["count"] == 10 and row["sample_count"] == 8 for row in result["periodic_posts"])
