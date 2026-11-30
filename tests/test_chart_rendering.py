"""Smoke tests: every chart used in the PDF must render to PNG via kaleido.

These tests catch two failure modes that the unit tests miss:
  1. API drift — the chart function's signature changes and the PDF's
     call site no longer matches (e.g. plot_network_graph expecting
     flows, plot_top_n_charts expecting a flat dict).
  2. Runtime render failure — the figure is valid Plotly but kaleido
     can't serialise it (colorscale incompatibility, unicode issue, etc.).

We pass production-shape inputs through each chart and verify a non-empty
PNG comes back. If the user reports "my PDF has no charts", one of these
tests should point to the culprit.
"""

from __future__ import annotations

import pytest

from app.reports.chart_images import ChartSpec, charts_available, figure_to_data_uri, render_charts_batch
from app.ui.charts import (
    plot_attack_timeline,
    plot_flow_timeline,
    plot_network_graph,
    plot_protocol_distribution,
    plot_top_n_charts,
    plot_world_map,
)

# Skip the whole module if kaleido is missing — no charts = no PDF charts.
pytest.importorskip("kaleido")


def _assert_renders(fig, label: str) -> None:
    """Render *fig* to PNG and assert we got non-empty bytes."""
    uri = figure_to_data_uri(fig, width=800, height=400)
    assert uri is not None, f"{label} returned None from figure_to_data_uri"
    assert uri.startswith("data:image/png;base64,"), f"{label} URI has wrong prefix"
    # The base64 payload should be non-trivially sized (>1KB for any real chart)
    payload = uri.split(",", 1)[1]
    assert len(payload) > 1000, f"{label} payload suspiciously small ({len(payload)} chars)"


@pytest.mark.skipif(not charts_available(), reason="kaleido not available")
class TestChartRendering:
    """Each chart function used in the PDF is exercised here."""

    def test_protocol_distribution_renders(self):
        fig = plot_protocol_distribution({"TCP": 966, "UDP": 237, "TLS": 678, "QUIC": 138})
        _assert_renders(fig, "protocol distribution")

    def test_protocol_distribution_single_proto(self):
        """Single-protocol capture should still produce a valid chart."""
        fig = plot_protocol_distribution({"TCP": 100})
        _assert_renders(fig, "single-proto distribution")

    def test_top_n_flat_dict(self):
        """plot_top_n_charts takes a flat dict[str, int] — this is the shape
        the PDF passes. Regression guard for the ``'<' not supported between
        dict and dict`` crash we hit in production."""
        fig = plot_top_n_charts(
            {"8.8.8.8": 245, "1.1.1.1": 40, "34.12.37.224": 1200},
            "Top Destination IPs",
        )
        _assert_renders(fig, "top-N chart")

    def test_top_n_count_label_matches_call_site_semantics(self):
        """The count axis must say what the values count: the dashboard passes
        flow counts (default "Flows"), the PDF passes packet sums ("Packets")."""
        default_fig = plot_top_n_charts({"8.8.8.8": 245}, "Top Destination IPs")
        assert default_fig.layout.xaxis.title.text == "Flows"
        pdf_fig = plot_top_n_charts({"8.8.8.8": 245}, "Top Destination IPs", count_label="Packets")
        assert pdf_fig.layout.xaxis.title.text == "Packets"
        _assert_renders(pdf_fig, "top-N chart with packet label")

    def test_flow_timeline(self):
        flows = [
            {"src": "10.0.0.1", "dst": "8.8.8.8", "proto": "TCP", "count": 10, "ts": 1_700_000_000},
            {"src": "10.0.0.1", "dst": "8.8.8.8", "proto": "TCP", "count": 5, "ts": 1_700_000_060},
            {"src": "10.0.0.1", "dst": "1.1.1.1", "proto": "UDP", "count": 2, "ts": 1_700_000_120},
        ]
        fig = plot_flow_timeline(flows)
        _assert_renders(fig, "flow timeline")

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
        _assert_renders(fig, "network graph")

    def test_world_map(self):
        geo = [
            {"ip": "8.8.8.8", "country": "United States", "city": "Mountain View", "lat": 37.386, "lon": -122.083},
            {"ip": "1.1.1.1", "country": "Australia", "city": "Sydney", "lat": -33.494, "lon": 143.210},
        ]
        fig = plot_world_map(geo)
        _assert_renders(fig, "world map")

    def test_attack_timeline(self):
        events = [
            {
                "timestamp": "2026-04-20T10:00:00",
                "event_type": "c2_beacon",
                "description": "Beacon to 34.12.37.224",
                "severity": "critical",
            },
            {
                "timestamp": "2026-04-20T10:01:00",
                "event_type": "dga_detection",
                "description": "DGA domain observed",
                "severity": "high",
            },
        ]
        fig = plot_attack_timeline(events)
        _assert_renders(fig, "attack timeline")

    def test_render_charts_batch_renders_multiple_charts_in_one_private_browser(self):
        """Real private Kaleido instance renders multiple charts in one browser session."""
        specs = [
            ChartSpec(
                title="Protocol Distribution",
                fig=plot_protocol_distribution({"TCP": 100, "UDP": 50}),
                alt="Protocol distribution",
                width=800,
                height=400,
            ),
            ChartSpec(
                title="Top IPs",
                fig=plot_top_n_charts({"8.8.8.8": 120, "1.1.1.1": 30}, "Top IPs"),
                alt="Top IPs",
                width=800,
                height=400,
            ),
            ChartSpec(
                title="Geographic Distribution",
                fig=plot_world_map(
                    [
                        {
                            "ip": "8.8.8.8",
                            "country": "United States",
                            "city": "Mountain View",
                            "lat": 37.386,
                            "lon": -122.083,
                        }
                    ]
                ),
                alt="Geographic distribution",
                width=800,
                height=400,
            ),
        ]
        batch = render_charts_batch(specs)
        assert batch.omitted_count == 0
        assert batch.error is None
        assert len(batch.data_uris) == 3
        for spec, uri, tag in zip(specs, batch.data_uris, batch.img_tags):
            assert uri is not None and uri.startswith("data:image/png;base64,"), f"{spec.title} failed to render"
            assert len(uri.split(",", 1)[1]) > 1000
            assert "<img " in tag and uri in tag

    def test_real_kaleido_stall_leaves_no_chrome_descendant_alive(self, tmp_path, monkeypatch):
        """Real Kaleido + Chrome stalling before exit must leave zero Chrome descendants alive."""
        import os
        import signal
        import subprocess
        import sys

        from app import config as C
        from app.reports import chart_images

        if os.name != "posix":
            pytest.skip("POSIX process-group liveness check")

        chrome_pids_file = tmp_path / "chrome_pids.txt"
        stall_worker = (
            "import asyncio, base64, json, os, pathlib, subprocess, sys, time\n"
            "import kaleido\n"
            "out_file = pathlib.Path(sys.argv[1])\n"
            "payload = json.loads(sys.stdin.read())\n"
            "def list_children(root):\n"
            "    by_ppid = {}\n"
            "    proc_dir = pathlib.Path('/proc')\n"
            "    if proc_dir.is_dir():\n"
            "        for entry in proc_dir.iterdir():\n"
            "            if not entry.name.isdigit():\n"
            "                continue\n"
            "            try:\n"
            "                raw = (entry / 'stat').read_text(encoding='utf-8', errors='replace')\n"
            "                after = raw[raw.rfind(')') + 1:].split()\n"
            "                by_ppid.setdefault(int(after[1]), []).append(int(entry.name))\n"
            "            except Exception:\n"
            "                continue\n"
            "    else:\n"
            "        cmd = ['ps', '-A', '-o', 'pid=,ppid=']\n"
            "        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)\n"
            "        for ln in proc.stdout.splitlines():\n"
            "            parts = ln.split()\n"
            "            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():\n"
            "                by_ppid.setdefault(int(parts[1]), []).append(int(parts[0]))\n"
            "    found, q = [], list(by_ppid.get(root, []))\n"
            "    while q:\n"
            "        p = q.pop()\n"
            "        if p not in found:\n"
            "            found.append(p)\n"
            "            q.extend(by_ppid.get(p, []))\n"
            "    return found\n"
            "async def run():\n"
            "    kw = dict(payload.get('kaleido_kwargs') or {})\n"
            "    kw['n'] = 1\n"
            "    async with kaleido.Kaleido(**kw) as renderer:\n"
            "        item = payload['charts'][0]\n"
            "        png = await renderer.calc_fig(item['fig'], opts=item['opts'], topojson=payload.get('topojson'))\n"
            "        sys.stdout.write(json.dumps({'index': 0, 'png_b64': base64.b64encode(png).decode()}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "        kids = list_children(os.getpid())\n"
            "        out_file.write_text('\\n'.join(str(p) for p in kids), encoding='utf-8')\n"
            "        # Synchronous stall while real Chrome is still alive in its own session.\n"
            "        time.sleep(60)\n"
            "asyncio.run(run())\n"
        )

        worker_pids: list[int] = []
        real_popen = subprocess.Popen

        def spawn_real_stalling_worker(cmd, **kwargs):
            if cmd and cmd[0] == "ps":
                return real_popen(cmd, **kwargs)
            proc = real_popen([sys.executable, "-I", "-c", stall_worker, str(chrome_pids_file)], **kwargs)
            worker_pids.append(proc.pid)
            return proc

        monkeypatch.setattr(C, "KALEIDO_BATCH_TIMEOUT_SECONDS", 6.0)
        monkeypatch.setattr(chart_images.subprocess, "Popen", spawn_real_stalling_worker)

        specs = [
            ChartSpec(
                title="Protocol Distribution",
                fig=plot_protocol_distribution({"TCP": 100, "UDP": 50}),
                alt="Protocol distribution",
                width=400,
                height=300,
                scale=1.0,
            ),
        ]
        batch = render_charts_batch(specs)

        assert batch.error is not None
        assert len(worker_pids) == 1
        assert chrome_pids_file.exists(), "real Chrome worker did not reach stall point before timeout"
        chrome_pids = [int(x) for x in chrome_pids_file.read_text(encoding="utf-8").splitlines() if x.strip()]
        assert chrome_pids, "expected at least one real Chrome descendant PID"

        try:
            with pytest.raises(ProcessLookupError):
                os.killpg(worker_pids[0], 0)
            for cpid in chrome_pids:
                with pytest.raises(ProcessLookupError):
                    os.kill(cpid, 0)
        finally:
            for pid in [*chrome_pids, *worker_pids]:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
