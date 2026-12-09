"""Tests for capture-quality and detector-visibility metrics."""

import json

import pytest

from app.analysis.visibility import build_capture_metrics


def test_capture_metrics_preserve_true_flow_totals_and_sample_cap():
    metrics = build_capture_metrics(
        {
            "__total_pkts": 12,
            "features": {
                "flows": [
                    {
                        "src": "10.0.0.1",
                        "dst": "203.0.113.4",
                        "proto": "tcp",
                        "count": 10,
                        "bytes": 9000,
                        "first_ts": 100.0,
                        "last_ts": 110.0,
                        "pkt_times": [100.0, 110.0],
                    }
                ],
                "artifacts": {"ips": ["10.0.0.1", "203.0.113.4"], "domains": ["example.test"]},
            },
            "zeek_tables": {},
            "pipeline_warnings": ["zeek_no_logs"],
        }
    )

    assert metrics["packet_count"] == 12
    assert metrics["parsed_packet_count"] == 10
    assert metrics["parse_ratio"] == round(10 / 12, 4)
    assert metrics["total_bytes"] == 9000
    assert metrics["sampled_flow_count"] == 1
    assert metrics["duration_seconds"] == 10.0
    assert "zeek" in metrics["visibility_gaps"]
    assert metrics["limitations"]


def test_capture_metrics_mark_clean_empty_detectors_as_partial_not_absent():
    metrics = build_capture_metrics(
        {
            "features": {"flows": [], "artifacts": {"ips": [], "domains": []}},
            "zeek_tables": {"conn": []},
            "dns_analysis": {"total_records": 0},
            "tls_analysis": {"total_certificates": 0},
            "yara_results": {},
            "osint": {},
            "correlations": [],
        }
    )

    assert metrics["detectors"]["packet_flow"] == "available"
    assert metrics["detectors"]["zeek"] == "available"
    assert metrics["detectors"]["dns"] == "available"
    assert metrics["detectors"]["correlation"] == "available"


def test_capture_metrics_ignore_missing_or_malformed_timestamps():
    metrics = build_capture_metrics(
        {
            "features": {
                "flows": [
                    {"count": 1, "bytes": 20, "first_ts": None, "last_ts": None, "pkt_times": [None, "bad"]},
                    {"count": 2, "bytes": 40, "first_ts": 100.0, "last_ts": 105.0, "pkt_times": []},
                ],
                "artifacts": {},
            }
        }
    )

    assert metrics["first_seen"] == "1970-01-01T00:01:40+00:00"
    assert metrics["last_seen"] == "1970-01-01T00:01:45+00:00"
    assert metrics["duration_seconds"] == 5.0


@pytest.mark.parametrize(
    ("first", "last"),
    [
        (-1e18, 1e18),  # OSError from the platform clock
        (-62135596801.0, 253402300800.0),  # year 0 and year 10000: ValueError
        ("nan", "inf"),  # parsed from text, as saved legacy rows may hold them
        (10**400, -(10**400)),  # integers too large for a float: OverflowError
    ],
    ids=["platform_clock", "calendar", "non_finite_text", "beyond_float"],
)
def test_capture_metrics_leave_unrepresentable_times_unset(first, last):
    # Saved or legacy state is not revalidated, so the metrics must not fail on hostile times.
    metrics = build_capture_metrics(
        {
            "features": {
                "flows": [{"count": 1, "bytes": 20, "first_ts": first, "last_ts": last, "pkt_times": []}],
                "artifacts": {},
            }
        }
    )

    assert metrics["first_seen"] is None and metrics["last_seen"] is None
    assert metrics["duration_seconds"] is None and metrics["parsed_packet_count"] == 1
    json.dumps(metrics, allow_nan=False)


def test_capture_metrics_take_bounds_and_duration_from_valid_times_only():
    flows = [
        {"count": 1, "first_ts": 0, "last_ts": "inf"},
        {"count": 1, "first_ts": 10**400, "last_ts": 5.0},
        {"count": 1, "first_ts": "nan", "last_ts": "nan", "pkt_times": [2.0, float("inf"), 3.0]},
        {"count": 1, "first_ts": -62135596800.5, "last_ts": 253402300800.0},
    ]
    metrics = build_capture_metrics({"features": {"flows": flows, "artifacts": {}}})

    assert metrics["first_seen"] == "1970-01-01T00:00:00+00:00"
    assert metrics["last_seen"] == "1970-01-01T00:00:05+00:00"
    assert metrics["duration_seconds"] == 5.0
    json.dumps(metrics, allow_nan=False)  # strict JSON: no inf or nan anywhere


def test_legacy_text_times_are_read_exactly_at_the_calendar_limits():
    flows = [
        {"count": 1, "first_ts": "-62135596800.000001", "last_ts": "253402300799.999999"},
        {"count": 1, "first_ts": "-1", "last_ts": "253402300800.000000"},
    ]
    metrics = build_capture_metrics({"features": {"flows": flows, "artifacts": {}}})

    # As floats, the first rounds into year 1 and the second into year 10000.
    assert metrics["first_seen"] == "1969-12-31T23:59:59+00:00"
    assert metrics["last_seen"] == "9999-12-31T23:59:59.999999+00:00"
    json.dumps(metrics, allow_nan=False)


def test_legacy_exponent_and_signed_text_times_are_dated():
    flows = [{"count": 1, "first_ts": "1.7e9", "last_ts": "+1700000000.5"}]
    metrics = build_capture_metrics({"features": {"flows": flows, "artifacts": {}}})
    assert metrics["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert metrics["last_seen"] == "2023-11-14T22:13:20.500000+00:00"


def test_capture_metrics_keep_times_before_1970_and_at_the_calendar_limits():
    flows = [{"count": 1, "first_ts": -62135596800.0, "last_ts": -1.0}, {"count": 1, "last_ts": 253402300799.5}]
    metrics = build_capture_metrics({"features": {"flows": flows, "artifacts": {}}})

    assert metrics["first_seen"] == "0001-01-01T00:00:00+00:00"
    assert metrics["last_seen"] == "9999-12-31T23:59:59.500000+00:00"
    json.dumps(metrics, allow_nan=False)
