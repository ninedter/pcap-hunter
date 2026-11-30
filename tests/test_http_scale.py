"""HTTP analysis stays bounded at the 200k-row Zeek cap."""

from __future__ import annotations

import tracemalloc

import pandas as pd

from app.pipeline.http_analysis import MAX_HTTP_FINDINGS, MAX_POST_GROUPS, analyze_http


def test_two_hundred_thousand_http_rows_keep_capped_findings_without_copying_the_log(monkeypatch):
    """The old path copied every column, then stored one finding per destination."""
    count = 200_000
    frame = pd.DataFrame(
        {
            "ts": [float(index) for index in range(count)],
            "uid": [f"C{index}" for index in range(count)],
            "id.orig_h": ["10.1.0.5"] * count,
            "id.resp_h": [f"203.0.113.{(index % 254) + 1}" for index in range(count)],
            "method": ["POST"] * count,
            "host": [f"203.0.113.{(index % 254) + 1}" for index in range(count)],
            "uri": ["/health"] * count,
            "user_agent": [f"curl/8.5.{index}" for index in range(count)],
            "status_code": [200] * count,
            "body": ["x" * 256] * count,
        }
    )

    def refuse_full_copy(*_args, **_kwargs):
        raise AssertionError("analyze_http copied the frame with to_dict")

    monkeypatch.setattr(pd.DataFrame, "to_dict", refuse_full_copy)
    tracemalloc.start()
    result = analyze_http(frame)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(result["ip_literal_hosts"]) <= MAX_HTTP_FINDINGS
    assert len(result["suspicious_user_agents"]) <= MAX_HTTP_FINDINGS
    assert len(result["periodic_posts"]) <= MAX_HTTP_FINDINGS
    assert len(result["basic_auth"]) <= MAX_HTTP_FINDINGS
    assert len(result["ip_literal_hosts"]) == MAX_HTTP_FINDINGS
    assert peak < 80 * 1024 * 1024
    # The group cap is the other half of the bound. Unique hosts above it are dropped.
    assert count > MAX_POST_GROUPS
