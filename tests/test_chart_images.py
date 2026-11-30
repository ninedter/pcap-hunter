"""Tests for the Plotly-to-PNG chart helper used by the PDF report."""

from __future__ import annotations

import asyncio
import base64
import os
import subprocess
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import plotly.graph_objects as go
import pytest

from app import config as C
from app.reports import chart_images
from tests.chart_process_assertions import assert_pid_dead, assert_process_group_dead, linux_stat_fields


def _fresh_cache() -> None:
    """Clear the lru_cache so availability check is re-evaluated per test."""
    chart_images._kaleido_available.cache_clear()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux /proc zombie semantics")
def test_unreaped_zombie_is_not_a_live_pid_or_process_group():
    """An exited child remains in /proc until reaped, but cannot do any work."""
    proc = subprocess.Popen([sys.executable, "-I", "-c", "pass"], start_new_session=True)
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            stat = linux_stat_fields(proc.pid)
            if stat is not None and stat[0] == "Z":
                break
            time.sleep(0.01)
        else:
            pytest.fail("child did not enter zombie state")

        os.kill(proc.pid, 0)
        os.killpg(proc.pid, 0)
        assert chart_images._pid_is_alive(proc.pid) is False
        assert chart_images._process_group_is_alive(proc.pid) is False
    finally:
        proc.wait(timeout=5)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux /proc process-group semantics")
def test_running_child_and_process_group_are_live():
    """The zombie check must still find a running worker."""
    proc = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)"], start_new_session=True)
    try:
        assert chart_images._pid_is_alive(proc.pid) is True
        assert chart_images._process_group_is_alive(proc.pid) is True
    finally:
        proc.kill()
        proc.wait(timeout=5)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux /proc process-group semantics")
def test_running_child_stays_live_when_proc_is_unavailable(tmp_path, monkeypatch):
    """Without procfs, the signal probe must not mistake a live child for a zombie."""
    real_path = chart_images.Path
    monkeypatch.setattr(chart_images, "Path", lambda path: tmp_path if path == "/proc" else real_path(path))
    proc = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)"], start_new_session=True)
    try:
        assert chart_images._pid_is_alive(proc.pid) is True
        assert chart_images._process_group_is_alive(proc.pid) is True
    finally:
        proc.kill()
        proc.wait(timeout=5)


class TestKaleidoAvailability:
    def test_charts_available_when_kaleido_missing(self):
        _fresh_cache()
        with patch.dict("sys.modules", {"kaleido": None}):
            with patch.object(chart_images, "_kaleido_available", return_value=False):
                assert chart_images.charts_available() is False

    def test_charts_available_when_kaleido_present(self):
        _fresh_cache()
        with patch.object(chart_images, "_kaleido_available", return_value=True):
            assert chart_images.charts_available() is True

    def test_availability_probe_is_bounded_when_worker_hangs(self, monkeypatch):
        """_kaleido_available() must bound startup and kill the hung worker process group."""
        _fresh_cache()
        pgids: list[int] = []
        hang_script = (
            "import subprocess, sys, time\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "time.sleep(60)\n"
        )
        real_popen = subprocess.Popen

        def spy_popen(cmd, **kwargs):
            if cmd and cmd[0] == "ps":
                return real_popen(cmd, **kwargs)
            proc = real_popen([sys.executable, "-I", "-c", hang_script], **kwargs)
            pgids.append(proc.pid)
            return proc

        monkeypatch.setattr(C, "KALEIDO_BATCH_TIMEOUT_SECONDS", 0.25)
        monkeypatch.setattr(chart_images.subprocess, "Popen", spy_popen)

        t0 = time.monotonic()
        available = chart_images.charts_available()
        elapsed = time.monotonic() - t0
        _fresh_cache()

        assert available is False
        assert elapsed < 2.0, f"availability probe hung for {elapsed:.2f}s"
        assert len(pgids) == 1
        assert_process_group_dead(pgids[0])


class TestFigureToDataUri:
    def test_none_figure_returns_none(self):
        _fresh_cache()
        assert chart_images.figure_to_data_uri(None) is None

    def test_returns_none_when_kaleido_unavailable(self):
        _fresh_cache()
        fig = go.Figure()
        with patch.object(chart_images, "_kaleido_available", return_value=False):
            assert chart_images.figure_to_data_uri(fig) is None

    def test_returns_data_uri_when_successful(self):
        _fresh_cache()
        fig = MagicMock(spec=go.Figure)
        fig.to_image.return_value = b"\x89PNG\r\n\x1a\nfakebytes"
        with patch.object(chart_images, "_kaleido_available", return_value=True):
            uri = chart_images.figure_to_data_uri(fig, width=100, height=50)
        assert uri is not None
        assert uri.startswith("data:image/png;base64,")
        payload = uri.split(",", 1)[1]
        assert base64.b64decode(payload) == b"\x89PNG\r\n\x1a\nfakebytes"
        fig.to_image.assert_called_once()
        kwargs = fig.to_image.call_args.kwargs
        assert kwargs.get("width") == 100
        assert kwargs.get("height") == 50
        assert kwargs.get("format") == "png"

    def test_returns_none_on_render_failure(self):
        _fresh_cache()
        fig = MagicMock(spec=go.Figure)
        fig.to_image.side_effect = RuntimeError("kaleido crashed")
        with patch.object(chart_images, "_kaleido_available", return_value=True):
            assert chart_images.figure_to_data_uri(fig) is None


class TestFigureToImgTag:
    def test_empty_string_when_uri_missing(self):
        _fresh_cache()
        with patch.object(chart_images, "figure_to_data_uri", return_value=None):
            assert chart_images.figure_to_img_tag(None, alt="x") == ""

    def test_escapes_alt_text(self):
        _fresh_cache()
        with patch.object(chart_images, "figure_to_data_uri", return_value="data:image/png;base64,AAA="):
            tag = chart_images.figure_to_img_tag(MagicMock(), alt='"<x>')
        assert 'alt="&quot;&lt;x&gt;"' in tag
        assert 'src="data:image/png;base64,AAA="' in tag

    def test_uses_default_css_class(self):
        _fresh_cache()
        with patch.object(chart_images, "figure_to_data_uri", return_value="data:image/png;base64,AAA="):
            tag = chart_images.figure_to_img_tag(MagicMock())
        assert 'class="report-chart"' in tag

    def test_custom_css_class(self):
        _fresh_cache()
        with patch.object(chart_images, "figure_to_data_uri", return_value="data:image/png;base64,AAA="):
            tag = chart_images.figure_to_img_tag(MagicMock(), css_class="my-chart")
        assert 'class="my-chart"' in tag


class TestSubprocessChartRendering:
    """Isolated child-process chart rendering with OS process-group kill on timeout (B15)."""

    def test_one_worker_process_and_one_chrome_per_pdf_for_n_charts(self, monkeypatch):
        """A PDF spawns exactly one worker child and the worker opens one Kaleido(n=1) instance."""
        import kaleido

        from app.reports import chart_render_worker
        from app.reports.pdf_generator import PDFReportGenerator, ReportConfig

        # 1) Verify PDFReportGenerator spawns exactly ONE child worker for all N>=5 charts.
        spawn_calls: list[list[str]] = []
        fake_worker_script = (
            "import base64, json, sys\n"
            "payload = json.loads(sys.stdin.read())\n"
            "for item in payload['charts']:\n"
            "    raw = f'PNG-chart-{item[\"index\"]}'.encode()\n"
            "    b64 = base64.b64encode(raw).decode()\n"
            "    sys.stdout.write(json.dumps({'index': item['index'], 'png_b64': b64}) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        real_popen = subprocess.Popen

        def spy_popen(cmd, **kwargs):
            if cmd and cmd[0] == "ps":
                return real_popen(cmd, **kwargs)
            spawn_calls.append(list(cmd))
            assert kwargs.get("start_new_session") is (os.name == "posix")
            return real_popen([sys.executable, "-I", "-c", fake_worker_script], **kwargs)

        monkeypatch.setattr(chart_images.subprocess, "Popen", spy_popen)

        features = {
            "flows": [
                {"src": "10.0.0.1", "dst": "8.8.8.8", "dport": 443, "proto": "TCP", "count": 10, "ts": 1_700_000_000},
                {"src": "10.0.0.2", "dst": "1.1.1.1", "dport": 53, "proto": "UDP", "count": 5, "ts": 1_700_000_060},
            ],
            "artifacts": {"ips": ["8.8.8.8", "1.1.1.1"], "domains": [], "urls": [], "hashes": [], "ja3": []},
        }
        gen = PDFReportGenerator(ReportConfig(include_charts=True))
        html = gen._build_html(
            report_md="# Test",
            features=features,
            osint=None,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
            beacon_df=None,
            correlations=None,
        )

        assert len(spawn_calls) == 1
        assert "-I" in spawn_calls[0]
        charts_section = html[
            html.index('<section id="charts">') : html.index("</section>", html.index('<section id="charts">'))
        ]
        assert charts_section.count("data:image/png;base64,") >= 5
        assert "omitted" not in charts_section.lower()

        # 2) Verify chart_render_worker._render_all opens exactly ONE Kaleido(n=1) for N charts.
        instances: list[object] = []

        class _CountingKaleido:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.entered = 0
                self.exited = 0
                self.renders = 0
                instances.append(self)

            async def __aenter__(self):
                self.entered += 1
                return self

            async def __aexit__(self, *exc_info):
                self.exited += 1

            async def calc_fig(self, fig, opts=None, topojson=None):
                self.renders += 1
                return f"PNG-{self.renders}".encode()

        emitted: list[dict] = []
        monkeypatch.setattr(kaleido, "Kaleido", _CountingKaleido)
        monkeypatch.setattr(chart_render_worker, "_emit", emitted.append)

        rc = asyncio.run(
            chart_render_worker._render_all(
                {
                    "kaleido_kwargs": {"n": 1, "mathjax": False},
                    "topojson": None,
                    "charts": [
                        {"index": i, "fig": {"data": [], "layout": {}}, "opts": {"format": "png"}} for i in range(6)
                    ],
                }
            )
        )
        assert rc == 0
        assert len(instances) == 1
        assert instances[0].kwargs.get("n") == 1
        assert instances[0].entered == 1
        assert instances[0].exited == 1
        assert instances[0].renders == 6
        assert [row["index"] for row in emitted] == [0, 1, 2, 3, 4, 5]

    @pytest.mark.parametrize(
        ("phase_name", "mode", "expected_rendered"),
        [
            ("startup_hang", "startup", 0),
            ("mid_render_hang", "mid_render", 1),
            ("synchronous_close_hang", "close", 3),
        ],
    )
    def test_child_hang_kills_entire_process_tree_including_new_session_grandchild(
        self, tmp_path, monkeypatch, phase_name, mode, expected_rendered
    ):
        """Startup, mid-render, or sync-close hang kills worker AND start_new_session grandchild."""
        pid_file = tmp_path / f"{phase_name}.grandchild.pid"
        # Mirror Choreographer's real behavior: spawn grandchild with start_new_session=True
        # (a DIFFERENT process group from the worker) and wait for it to record its PID
        # before emitting lines and stalling so tests never flake on startup timing.
        grandchild_code = (
            "import os, pathlib, sys, time\n"
            "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()), encoding='utf-8')\n"
            "time.sleep(60)\n"
        )
        worker_code = (
            "import base64, json, os, pathlib, subprocess, sys, time\n"
            "mode = sys.argv[1]\n"
            "pid_path = pathlib.Path(sys.argv[2])\n"
            "gc_code = sys.argv[3]\n"
            "payload = json.loads(sys.stdin.read())\n"
            "kw = {'start_new_session': True} if os.name == 'posix' else {}\n"
            "subprocess.Popen([sys.executable, '-I', '-c', gc_code, str(pid_path)], **kw)\n"
            "deadline = time.monotonic() + 5.0\n"
            "while not pid_path.exists() and time.monotonic() < deadline:\n"
            "    time.sleep(0.01)\n"
            "if mode == 'mid_render':\n"
            "    b64 = base64.b64encode(b'PNG-0').decode()\n"
            "    sys.stdout.write(json.dumps({'index': 0, 'png_b64': b64}) + '\\n')\n"
            "    sys.stdout.flush()\n"
            "elif mode == 'close':\n"
            "    for item in payload['charts']:\n"
            "        raw = f'PNG-{item[\"index\"]}'.encode()\n"
            "        b64 = base64.b64encode(raw).decode()\n"
            "        sys.stdout.write(json.dumps({'index': item['index'], 'png_b64': b64}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "time.sleep(60)\n"
        )

        pgids: list[int] = []
        real_popen = subprocess.Popen

        def spawn_hanging_worker(cmd, **kwargs):
            if cmd and cmd[0] == "ps":
                return real_popen(cmd, **kwargs)
            proc = real_popen(
                [sys.executable, "-I", "-c", worker_code, mode, str(pid_file), grandchild_code],
                **kwargs,
            )
            pgids.append(proc.pid)
            return proc

        monkeypatch.setattr(C, "KALEIDO_BATCH_TIMEOUT_SECONDS", 1.0)
        monkeypatch.setattr(chart_images.subprocess, "Popen", spawn_hanging_worker)

        specs = [
            chart_images.ChartSpec(title="Chart 0", fig=go.Figure(layout={"title": "c0"})),
            chart_images.ChartSpec(title="Chart 1", fig=go.Figure(layout={"title": "c1"})),
            chart_images.ChartSpec(title="Chart 2", fig=go.Figure(layout={"title": "c2"})),
        ]

        t0 = time.monotonic()
        batch = chart_images.render_charts_batch(specs)
        elapsed = time.monotonic() - t0

        assert elapsed < 3.5, f"{phase_name} hung for {elapsed:.2f}s"
        assert len(pgids) == 1
        assert pid_file.exists(), f"{phase_name}: detached grandchild did not start before timeout"
        grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert grandchild_pid != pgids[0]

        try:
            assert_process_group_dead(pgids[0])
            assert_process_group_dead(grandchild_pid)
            assert_pid_dead(grandchild_pid)
        finally:
            # Safety cleanup if a test failure left the detached grandchild alive.
            if os.name == "posix":
                import signal

                for target in (grandchild_pid, pgids[0]):
                    try:
                        os.killpg(target, signal.SIGKILL)
                    except OSError:
                        pass

        assert batch.error is not None
        rendered = [uri for uri in batch.data_uris if uri is not None]
        assert len(rendered) == expected_rendered
        assert batch.omitted_count == 3 - expected_rendered
        if expected_rendered == 1:
            assert base64.b64decode(rendered[0].split(",", 1)[1]) == b"PNG-0"

    def test_proc_stat_parser_walks_descendant_tree_without_ps(self, tmp_path):
        """Linux /proc/<pid>/stat parser handles spaces/parens in comm and walks multi-level trees."""
        entries = {
            100: "100 (python3) S 1 100 100 0 -1 0\n",
            101: "101 (chrome (wrapper)) S 100 101 101 0 -1 0\n",
            102: "102 (chrome helper (gpu)) S 101 101 101 0 -1 0\n",
            103: "103 (unrelated) S 1 103 103 0 -1 0\n",
        }
        for pid, content in entries.items():
            pdir = tmp_path / str(pid)
            pdir.mkdir()
            (pdir / "stat").write_text(content, encoding="utf-8")
        (tmp_path / "self").mkdir()  # non-numeric /proc entry must be ignored

        pairs = chart_images._read_proc_pid_ppid_pairs(tmp_path)
        descendants = chart_images._collect_descendant_pids(100, pairs=pairs)
        assert set(descendants) == {101, 102}

    def test_pdf_renders_omitted_note_on_worker_timeout(self, monkeypatch):
        """When the chart worker times out, PDFReportGenerator renders a visible omission note."""
        from app.reports.pdf_generator import PDFReportGenerator, ReportConfig

        hang_script = (
            "import subprocess, sys, time\n"
            "sys.stdin.read()\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "time.sleep(60)\n"
        )
        pgids: list[int] = []
        real_popen = subprocess.Popen

        def spawn_hanging_worker(cmd, **kwargs):
            if cmd and cmd[0] == "ps":
                return real_popen(cmd, **kwargs)
            proc = real_popen([sys.executable, "-I", "-c", hang_script], **kwargs)
            pgids.append(proc.pid)
            return proc

        monkeypatch.setattr(C, "KALEIDO_BATCH_TIMEOUT_SECONDS", 0.25)
        monkeypatch.setattr(chart_images.subprocess, "Popen", spawn_hanging_worker)

        features = {
            "flows": [
                {"src": "10.0.0.1", "dst": "8.8.8.8", "dport": 443, "proto": "TCP", "count": 10, "ts": 1_700_000_000},
            ],
            "artifacts": {"ips": ["8.8.8.8"], "domains": [], "urls": [], "hashes": [], "ja3": []},
        }
        gen = PDFReportGenerator(ReportConfig(include_charts=True))
        html = gen._build_html(
            report_md="# Test",
            features=features,
            osint=None,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
            beacon_df=None,
            correlations=None,
        )

        assert len(pgids) == 1
        assert_process_group_dead(pgids[0])
        charts_section = html[
            html.index('<section id="charts">') : html.index("</section>", html.index('<section id="charts">'))
        ]
        assert charts_section.count("data:image/png;base64,") == 0
        assert "omitted" in charts_section.lower()

    def test_timed_out_report_followed_by_healthy_report_renders_cleanly(self, monkeypatch):
        """A killed worker from report 1 cannot affect report 2."""
        run_no = {"n": 0}
        pgids: list[int] = []
        real_popen = subprocess.Popen

        hang_script = "import sys, time; sys.stdin.read(); time.sleep(60)\n"
        ok_script = (
            "import base64, json, sys\n"
            "payload = json.loads(sys.stdin.read())\n"
            "for item in payload['charts']:\n"
            "    title = item['fig']['layout']['title']['text']\n"
            "    b64 = base64.b64encode(f'PNG-{title}'.encode()).decode()\n"
            "    sys.stdout.write(json.dumps({'index': item['index'], 'png_b64': b64}) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )

        def spawn_worker(cmd, **kwargs):
            if cmd and cmd[0] == "ps":
                return real_popen(cmd, **kwargs)
            run_no["n"] += 1
            script = hang_script if run_no["n"] == 1 else ok_script
            proc = real_popen([sys.executable, "-I", "-c", script], **kwargs)
            pgids.append(proc.pid)
            return proc

        monkeypatch.setattr(C, "KALEIDO_BATCH_TIMEOUT_SECONDS", 0.25)
        monkeypatch.setattr(chart_images.subprocess, "Popen", spawn_worker)

        res1 = chart_images.render_charts_batch(
            [chart_images.ChartSpec(title="A", fig=go.Figure(layout={"title": "first"}))]
        )
        assert res1.data_uris == [None]
        assert res1.omitted_count == 1
        assert_process_group_dead(pgids[0])

        res2 = chart_images.render_charts_batch(
            [
                chart_images.ChartSpec(title="B1", fig=go.Figure(layout={"title": "second-1"})),
                chart_images.ChartSpec(title="B2", fig=go.Figure(layout={"title": "second-2"})),
            ]
        )
        assert res2.omitted_count == 0
        assert res2.error is None
        decoded = [base64.b64decode(uri.split(",", 1)[1]) for uri in res2.data_uris if uri]
        assert decoded == [b"PNG-second-1", b"PNG-second-2"]

    def test_two_concurrent_reports_are_isolated_in_separate_processes(self, monkeypatch):
        """Concurrent PDFs run in independent child processes and never swap charts."""
        worker_script = (
            "import base64, json, sys, time\n"
            "payload = json.loads(sys.stdin.read())\n"
            "for item in payload['charts']:\n"
            "    title = item['fig']['layout']['title']['text']\n"
            "    time.sleep(0.03 if title.startswith('A') else 0.01)\n"
            "    b64 = base64.b64encode(f'PNG-{title}'.encode()).decode()\n"
            "    sys.stdout.write(json.dumps({'index': item['index'], 'png_b64': b64}) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        pids: list[int] = []
        pid_lock = threading.Lock()
        real_popen = subprocess.Popen

        def spawn_worker(cmd, **kwargs):
            if cmd and cmd[0] == "ps":
                return real_popen(cmd, **kwargs)
            proc = real_popen([sys.executable, "-I", "-c", worker_script], **kwargs)
            with pid_lock:
                pids.append(proc.pid)
            return proc

        monkeypatch.setattr(chart_images.subprocess, "Popen", spawn_worker)

        results: dict[str, list[bytes]] = {}
        errors: list[BaseException] = []

        def _render_report(case_id: str) -> None:
            try:
                specs = [
                    chart_images.ChartSpec(title=f"{case_id}-{i}", fig=go.Figure(layout={"title": f"{case_id}-{i}"}))
                    for i in range(3)
                ]
                batch = chart_images.render_charts_batch(specs)
                assert batch.omitted_count == 0
                results[case_id] = [base64.b64decode(uri.split(",", 1)[1]) for uri in batch.data_uris if uri]
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        t_a = threading.Thread(target=_render_report, args=("A",))
        t_b = threading.Thread(target=_render_report, args=("B",))
        t_a.start()
        t_b.start()
        t_a.join(timeout=10)
        t_b.join(timeout=10)

        assert errors == []
        assert len(set(pids)) == 2
        assert results == {
            "A": [b"PNG-A-0", b"PNG-A-1", b"PNG-A-2"],
            "B": [b"PNG-B-0", b"PNG-B-1", b"PNG-B-2"],
        }

    def test_no_private_kaleido_attributes_in_chart_modules(self):
        """Neither chart_images.py nor chart_render_worker.py may access Kaleido private attributes."""
        from pathlib import Path

        forbidden = (
            "_global_server",
            "_initialized",
            "_main_render_coroutines",
            "_watch_dog_task",
            "_html_tmp_dir",
            "start_sync_server",
            "stop_sync_server",
        )
        for rel in ("app/reports/chart_images.py", "app/reports/chart_render_worker.py"):
            source = Path(rel).read_text(encoding="utf-8")
            for token in forbidden:
                assert token not in source, f"{rel} still references forbidden Kaleido internal {token!r}"
