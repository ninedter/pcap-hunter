"""Smoke tests for the report’s SVG rendering of dashboard figures."""

from __future__ import annotations

import math
from datetime import UTC, datetime
from xml.etree import ElementTree

from app.analysis.narrator import TimelineEvent
from app.reports.chart_svg import figure_to_svg
from app.reports.charts import (
    plot_attack_timeline,
    plot_flow_timeline,
    plot_network_graph,
    plot_protocol_distribution,
    plot_top_n_charts,
    plot_world_map,
)

_NS = {"svg": "http://www.w3.org/2000/svg"}


def _assert_renders(fig, label: str, element: str):
    svg = figure_to_svg(fig, width=800, height=400, alt=label)
    root = ElementTree.fromstring(svg)
    assert root.tag == f"{{{_NS['svg']}}}svg"
    assert root.attrib["aria-label"] == label
    assert root.find("svg:title", _NS).text == label
    assert root.find(f"svg:{element}", _NS) is not None
    return root


def _assert_pie(root, expected):
    strokes = [element.attrib["stroke"] for element in root.findall("svg:circle", _NS)]
    swatches = [element.attrib["fill"] for element in root.findall("svg:rect", _NS)]
    labels = [element.text.split(" (", 1)[0] for element in root.findall("svg:text", _NS) if " (" in element.text]
    assert list(zip(labels, strokes, strict=True)) == expected
    assert swatches == strokes


class TestChartRendering:
    """Each chart function used in the PDF is exercised here."""

    def test_protocol_distribution_renders(self):
        fig = plot_protocol_distribution({"TCP": 966, "UDP": 237, "TLS": 678, "QUIC": 138})
        root = _assert_renders(fig, "protocol distribution", "circle")
        _assert_pie(root, [("TCP", "#2b8de0"), ("TLS", "#7d46c8"), ("UDP", "#2fac55"), ("QUIC", "#f3aa35")])

    def test_protocol_distribution_assigns_default_colors_after_sorting(self):
        fig = plot_protocol_distribution({"UDP": 10, "ZERO": 0, "TCP": 100, "NEGATIVE": -10})
        root = _assert_renders(fig, "sorted distribution", "circle")
        _assert_pie(root, [("TCP", "#2b8de0"), ("UDP", "#7d46c8")])

    def test_protocol_distribution_preserves_explicit_label_colors(self):
        fig = plot_protocol_distribution({"UDP": 10, "TCP": 100})
        fig.update_traces(marker_colors=["#ff0000", "#00ff00"])
        root = _assert_renders(fig, "explicit colors", "circle")
        _assert_pie(root, [("TCP", "#00ff00"), ("UDP", "#ff0000")])

    def test_protocol_distribution_extends_palette_before_repeating(self):
        protocols = ["TCP", "UDP", "TLS", "QUIC", "DNS", "HTTP", "SSH", "ARP", "ICMP", "NTP", "DHCP"]
        fig = plot_protocol_distribution(dict(zip(protocols, range(11, 0, -1), strict=True)))
        root = _assert_renders(fig, "extended distribution", "circle")
        colors = [element.attrib["stroke"] for element in root.findall("svg:circle", _NS)]
        assert len(set(colors)) == len(colors) == len(protocols)
        assert colors[5] == "#84bded"
        assert colors[10] == "#155890"
        _assert_pie(root, list(zip(protocols, colors, strict=True)))

    def test_protocol_distribution_single_proto(self):
        """Single-protocol capture should still produce a valid chart."""
        fig = plot_protocol_distribution({"TCP": 100})
        root = _assert_renders(fig, "single-proto distribution", "circle")
        _assert_pie(root, [("TCP", "#2b8de0")])
        assert "TCP (100.0%)" in [node.text for node in root.findall("svg:text", _NS)]

    def test_top_n_flat_dict(self):
        """plot_top_n_charts takes a flat dict[str, int] — this is the shape
        the PDF passes. Regression guard for the ``'<' not supported between
        dict and dict`` crash we hit in production."""
        fig = plot_top_n_charts(
            {"8.8.8.8": 245, "1.1.1.1": 40, "34.12.37.224": 1200},
            "Top Destination IPs",
        )
        root = _assert_renders(fig, "top-N chart", "rect")
        labels = [node.text for node in root.findall("svg:text", _NS) if node.get("text-anchor") == "end"]
        assert labels == ["34.12.37.224", "8.8.8.8", "1.1.1.1"]
        bars = root.findall("svg:rect", _NS)
        widths = [float(bar.attrib["width"]) for bar in bars]
        assert len(widths) == 3
        assert math.isclose(widths[1] / widths[0], 245 / 1200, abs_tol=1e-5)
        assert math.isclose(widths[2] / widths[0], 40 / 1200, abs_tol=1e-5)
        assert {bar.attrib["fill"] for bar in bars} == {"rgba(74, 144, 226, 0.7)"}

    def test_top_n_count_label_matches_call_site_semantics(self):
        """The count axis must say what the values count: the dashboard passes
        flow counts (default "Flows"), the PDF passes packet sums ("Packets")."""
        default_fig = plot_top_n_charts({"8.8.8.8": 245}, "Top Destination IPs")
        assert default_fig.layout.xaxis.title.text == "Flows"
        pdf_fig = plot_top_n_charts({"8.8.8.8": 245}, "Top Destination IPs", count_label="Packets")
        assert pdf_fig.layout.xaxis.title.text == "Packets"
        for fig, unit in [(default_fig, "Flows"), (pdf_fig, "Packets")]:
            root = _assert_renders(fig, f"top-N chart with {unit.lower()} label", "rect")
            assert [node.text for node in root.findall("svg:text", _NS)][-1] == unit

    def test_flow_timeline(self):
        flows = [
            {
                "src": "10.0.0.1",
                "dst": "8.8.8.8",
                "proto": "TCP",
                "count": 10,
                "pkt_times": [1_700_000_000, 1_700_000_001],
            },
            {
                "src": "10.0.0.1",
                "dst": "8.8.8.8",
                "proto": "TCP",
                "count": 5,
                "pkt_times": [1_700_000_060, 1_700_000_062],
            },
            {
                "src": "10.0.0.1",
                "dst": "1.1.1.1",
                "proto": "UDP",
                "count": 2,
                "pkt_times": [1_700_000_120, 1_700_000_123],
            },
        ]
        fig = plot_flow_timeline(flows)
        root = _assert_renders(fig, "flow timeline", "circle")
        points = root.findall("svg:circle", _NS)
        assert [point.attrib["fill"] for point in points] == ["#2b8de0", "#2b8de0", "#7d46c8"]
        times = [float(point.attrib["cx"]) for point in points]
        assert times[0] < times[1] < times[2]
        durations = [float(point.attrib["cy"]) for point in points]
        assert durations[0] > durations[1] > durations[2]
        labels = {node.text for node in root.findall("svg:text", _NS)}
        assert {"Flow Duration (s)", "Volume (pkts/sec)", "TCP", "UDP", "Volume"} <= labels

    def test_network_graph_takes_flows_positionally(self):
        """Regression guard: plot_network_graph takes ``flows`` as its first
        positional arg, not ``ip_data``. Passing the wrong shape used to
        silently produce an empty chart in the PDF."""
        flows = [
            {"src": "10.0.0.1", "dst": "8.8.8.8", "count": 10},
            {"src": "10.0.0.1", "dst": "34.12.37.224", "count": 200},
            {"src": "10.0.0.2", "dst": "8.8.8.8", "count": 50},
        ]
        fig = plot_network_graph(flows)
        root = _assert_renders(fig, "network graph", "circle")
        labels = {node.text for node in root.findall("svg:text", _NS)}
        assert {"10.0.0.1", "10.0.0.2", "8.8.8.8", "34.12.37.224"} <= labels
        nodes = root.findall("svg:circle", _NS)
        assert len(nodes) == 4 and {node.get("fill") for node in nodes} == {"#4dabf7"}
        widths = [float(edge.attrib["stroke-width"]) for edge in root.findall("svg:line", _NS)]
        assert len(widths) == 3 and max(widths) == 3.5

    def test_world_map(self):
        geo = [
            {"ip": "8.8.8.8", "country": "United States", "city": "Mountain View", "lat": 37.386, "lon": -122.083},
            {"ip": "1.1.1.1", "country": "Australia", "city": "Sydney", "lat": -33.494, "lon": 143.210},
        ]
        fig = plot_world_map(geo, threat_scores={"8.8.8.8": 0.9})
        root = _assert_renders(fig, "world map", "g")
        basemap = root.findall("svg:g/svg:path", _NS)
        assert [path.attrib["fill"] for path in basemap] == ["#222", "none"]
        markers = root.findall("svg:circle", _NS)
        assert [marker.attrib["fill"] for marker in markers] == ["#4dabf7", "#ff6b6b"]
        assert float(markers[0].attrib["cx"]) > float(markers[1].attrib["cx"])
        assert float(markers[0].attrib["cy"]) > float(markers[1].attrib["cy"])

    def test_attack_timeline(self):
        events = [
            TimelineEvent(
                timestamp=datetime(2026, 4, 20, 10, 0, tzinfo=UTC),
                event_type="c2_beacon",
                description="Beacon to 34.12.37.224",
                severity="critical",
            ).to_dict(),
            TimelineEvent(
                timestamp=datetime(2026, 4, 20, 10, 1, tzinfo=UTC),
                event_type="dga_detection",
                description="DGA domain observed",
                severity="high",
            ).to_dict(),
        ]
        root = _assert_renders(plot_attack_timeline(events), "attack timeline", "path")
        labels = {node.text for node in root.findall("svg:text", _NS)}
        assert {"Critical", "High", "C2 Beacon", "Dga Detection", "Time (UTC) · 2026-04-20", "10:00:00"} <= labels
        markers = root.findall("svg:path", _NS)
        assert [marker.attrib["fill"] for marker in markers] == ["#FF4444", "#FF8C00"]
        positions = [tuple(map(float, marker.attrib["d"].split()[0][1:].split(","))) for marker in markers]
        assert positions[0][0] < positions[1][0] and positions[0][1] < positions[1][1]

    def test_flow_timeline_ignores_nonfinite_points_and_handles_empty_series(self):
        flows = [
            {
                "src": "10.0.0.1",
                "dst": "8.8.8.8",
                "proto": "TCP",
                "count": 10,
                "first_ts": 1_700_000_000,
                "last_ts": math.inf,
                "pkt_times": [1_700_000_000],
            },
            {
                "src": "10.0.0.1",
                "dst": "1.1.1.1",
                "proto": "TCP",
                "count": 5,
                "first_ts": 1_700_000_060,
                "last_ts": 1_700_000_061,
                "pkt_times": [1_700_000_060, 1_700_000_061],
            },
        ]
        fig = plot_flow_timeline(flows)
        root = _assert_renders(fig, "flow timeline", "circle")
        assert len(root.findall("svg:circle", _NS)) == 1
        assert root.find("svg:path", _NS) is not None
        assert all(value not in {"nan", "inf", "-inf"} for node in root.iter() for value in node.attrib.values())
        assert figure_to_svg(plot_flow_timeline([]), alt="empty", width=800, height=400) == ""
        assert figure_to_svg(plot_protocol_distribution({"TCP": 0}), alt="empty", width=800, height=400) == ""

    def test_protocol_and_alt_text_are_xml_safe(self):
        label = '<script>alert("x")</script> & TCP'
        root = _assert_renders(plot_protocol_distribution({label: 42}), label, "circle")
        assert any(label in node.text for node in root.findall("svg:text", _NS))
        assert root.find(".//svg:script", _NS) is None
