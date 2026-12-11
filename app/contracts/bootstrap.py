"""Persisted, versioned packet sample aggregates for workbench bootstrap."""

from __future__ import annotations

import math
from typing import Any

# Version 2 adds the sampled window the heatmap buckets cover (heatmap_start, heatmap_span_seconds).
BOOTSTRAP_CHART_VERSION = 2
BOOTSTRAP_CHART_KEY = "_bootstrap_charts"


def as_number(value: Any, default: float = 0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


def sample_sequence(value: Any) -> list[Any] | tuple[Any, ...]:
    return value if isinstance(value, (list, tuple)) else []


def _histogram(values: list[float], buckets: int = 8) -> list[dict[str, int | str]]:
    if not values:
        return []
    low, high = min(values), max(values)
    if high <= low:
        return [{"bucket": str(round(low, 2)), "count": len(values)}]
    width = (high - low) / buckets
    counts = [0] * buckets
    for value in values:
        index = min(buckets - 1, int((value - low) / width))
        counts[index] += 1
    return [{"bucket": str(round(low + index * width, 2)), "count": count} for index, count in enumerate(counts)]


def packet_sample_charts(flows: list[dict[str, Any]]) -> dict[str, Any]:
    """Build compact charts from saved packet samples."""
    packet_lengths: list[float] = []
    inter_arrivals: list[float] = []
    heatmap_buckets = [0] * 48
    timestamps: list[float] = []
    for flow in flows:
        packet_lengths.extend(as_number(value) for value in sample_sequence(flow.get("pkt_lens")))
        times = sorted(as_number(value) for value in sample_sequence(flow.get("pkt_times")))
        timestamps.extend(times)
        inter_arrivals.extend(max(0, b - a) for a, b in zip(times, times[1:], strict=False))
    heatmap_start: float | None = None
    heatmap_span: float | None = None
    if timestamps:
        start, end = min(timestamps), max(timestamps)
        span = max(1, end - start)
        # The buckets cover the sampled packets, not the whole capture: a flow keeps only its first
        # MAX_FLOW_SAMPLES timestamps, so the window can end well before the capture does.
        heatmap_start, heatmap_span = start, span
        for timestamp in timestamps:
            heatmap_buckets[min(47, int((timestamp - start) / span * 48))] += 1
        peak = max(heatmap_buckets) or 1
        heatmap = [min(5, math.ceil(value / peak * 5)) for value in heatmap_buckets]
    else:
        heatmap = []

    return {
        "schema_version": BOOTSTRAP_CHART_VERSION,
        "packet_sizes": _histogram(packet_lengths),
        "inter_arrivals": _histogram(inter_arrivals, buckets=6),
        "heatmap": heatmap,
        "heatmap_start": heatmap_start,
        "heatmap_span_seconds": heatmap_span,
    }


def _optional_number(value: object) -> bool:
    return value is None or (type(value) in (int, float) and math.isfinite(value))


def _has_chart_lists(payload: dict[str, Any]) -> bool:
    return all(isinstance(payload.get(key), list) for key in ("packet_sizes", "inter_arrivals", "heatmap"))


def read_packet_sample_charts(payload: object, flows: list[dict[str, Any]]) -> dict[str, Any]:
    """Use current aggregates or rebuild them from historical flow data.

    A version 1 aggregate has no sampled window. It is rebuilt when the flows still hold packet
    timestamps; otherwise its charts are kept as saved, with no window, so the heatmap keeps its
    buckets and is labelled by bucket number instead of time.
    """
    if not isinstance(payload, dict) or type(payload.get("schema_version")) is not int:
        return packet_sample_charts(flows)
    version = payload["schema_version"]
    if (
        version == BOOTSTRAP_CHART_VERSION
        and _has_chart_lists(payload)
        and all(key in payload and _optional_number(payload[key]) for key in ("heatmap_start", "heatmap_span_seconds"))
    ):
        return payload
    has_samples = any(sample_sequence(flow.get("pkt_times")) for flow in flows if isinstance(flow, dict))
    if version == 1 and _has_chart_lists(payload) and not has_samples:
        return payload | {"heatmap_start": None, "heatmap_span_seconds": None}
    return packet_sample_charts(flows)
