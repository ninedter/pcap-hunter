"""Tests for the Plotly-to-PNG chart helper used by the PDF report."""

from __future__ import annotations

import asyncio
import base64
import threading
import time
from unittest.mock import MagicMock, patch

import plotly.graph_objects as go

from app import config as C
from app.reports import chart_images


def _fresh_cache() -> None:
    """Clear the lru_cache so availability check is re-evaluated per test."""
    chart_images._kaleido_available.cache_clear()


class TestKaleidoAvailability:
    def test_charts_available_when_kaleido_missing(self):
        _fresh_cache()
        with patch.dict("sys.modules", {"kaleido": None}):
            # With kaleido patched to None, the import inside _kaleido_available
            # should raise ImportError and return False.
            with patch.object(chart_images, "_kaleido_available", return_value=False):
                assert chart_images.charts_available() is False

    def test_charts_available_when_kaleido_present(self):
        _fresh_cache()
        with patch.object(chart_images, "_kaleido_available", return_value=True):
            assert chart_images.charts_available() is True

    def test_availability_probe_is_bounded_when_chrome_startup_hangs(self, monkeypatch):
        """_kaleido_available() must never hang indefinitely if Chrome startup stalls."""
        import kaleido

        _fresh_cache()
        closed = []

        class _HangingKaleido:
            def __init__(self, **kwargs):
                self.subprocess = MagicMock()
                self.subprocess.poll.return_value = None

            async def __aenter__(self):
                await asyncio.sleep(10)
                return self

            async def close(self):
                closed.append(True)

        monkeypatch.setattr(C, "KALEIDO_START_TIMEOUT_SECONDS", 0.15)
        monkeypatch.setattr(C, "KALEIDO_CLOSE_TIMEOUT_SECONDS", 0.2)
        monkeypatch.setattr(kaleido, "Kaleido", _HangingKaleido)

        t0 = time.monotonic()
        available = chart_images.charts_available()
        elapsed = time.monotonic() - t0
        _fresh_cache()

        assert available is False
        assert elapsed < 1.5, f"availability probe hung for {elapsed:.2f}s"
        assert closed == [True]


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


class _FakeSubprocess:
    """Minimal Popen stand-in verifying Chrome is killed when still alive."""

    def __init__(self, *, alive: bool = True) -> None:
        self._alive = alive
        self.killed = False

    def poll(self):
        return None if self._alive else 0

    def kill(self):
        self.killed = True
        self._alive = False

    def wait(self, timeout=None):
        return -9 if self.killed else 0


class TestPrivateKaleidoBatchRendering:
    """Private per-PDF Kaleido instance with bounded timeouts and zero global singleton."""

    def test_chrome_launched_once_per_pdf_for_n_charts(self, monkeypatch):
        """A full PDF with N>=5 charts opens and closes exactly one private Kaleido instance."""
        import kaleido

        from app.reports.pdf_generator import PDFReportGenerator, ReportConfig

        instances: list[object] = []

        class _CountingKaleido:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.enters = 0
                self.closes = 0
                self.renders = 0
                self.subprocess = _FakeSubprocess(alive=False)
                instances.append(self)

            async def __aenter__(self):
                self.enters += 1
                return self

            async def calc_fig(self, fig, opts=None, topojson=None):
                self.renders += 1
                return f"\x89PNG-chart-{self.renders}".encode()

            async def close(self):
                self.closes += 1

        monkeypatch.setattr(kaleido, "Kaleido", _CountingKaleido)
        # Global sync server must NEVER be touched.
        with (
            patch.object(kaleido, "start_sync_server", side_effect=AssertionError("must not use global server")),
            patch.object(kaleido, "stop_sync_server", side_effect=AssertionError("must not use global server")),
        ):
            features = {
                "flows": [
                    {
                        "src": "10.0.0.1",
                        "dst": "8.8.8.8",
                        "dport": 443,
                        "proto": "TCP",
                        "count": 10,
                        "ts": 1_700_000_000,
                    },
                    {
                        "src": "10.0.0.2",
                        "dst": "1.1.1.1",
                        "dport": 53,
                        "proto": "UDP",
                        "count": 5,
                        "ts": 1_700_000_060,
                    },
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

        assert len(instances) == 1, f"expected 1 private Kaleido instance for PDF, got {len(instances)}"
        inst = instances[0]
        assert inst.kwargs.get("n") == 1
        assert inst.enters == 1
        assert inst.closes == 1
        assert inst.renders >= 5
        charts_section = html[
            html.index('<section id="charts">') : html.index("</section>", html.index('<section id="charts">'))
        ]
        assert charts_section.count("data:image/png;base64,") == inst.renders
        assert "omitted" not in charts_section.lower()

    def test_hang_at_chrome_startup_times_out_kills_chrome_and_emits_pdf_note(self, monkeypatch):
        """A hang in Kaleido.__aenter__ times out, kills Chrome, never calls fig.to_image, and notes omission."""
        import kaleido

        from app.reports.pdf_generator import PDFReportGenerator, ReportConfig

        created: list[object] = []

        class _StartupHangKaleido:
            def __init__(self, **kwargs):
                self.subprocess = _FakeSubprocess(alive=True)
                self.closed = False
                created.append(self)

            async def __aenter__(self):
                await asyncio.sleep(10)
                return self

            async def close(self):
                self.closed = True
                # Leave subprocess alive during close to verify the safety kill path too.

        monkeypatch.setattr(C, "KALEIDO_START_TIMEOUT_SECONDS", 0.15)
        monkeypatch.setattr(C, "KALEIDO_CLOSE_TIMEOUT_SECONDS", 0.2)
        monkeypatch.setattr(kaleido, "Kaleido", _StartupHangKaleido)

        features = {
            "flows": [
                {"src": "10.0.0.1", "dst": "8.8.8.8", "dport": 443, "proto": "TCP", "count": 10, "ts": 1_700_000_000},
            ],
            "artifacts": {"ips": ["8.8.8.8"], "domains": [], "urls": [], "hashes": [], "ja3": []},
        }

        t0 = time.monotonic()
        with patch.object(go.Figure, "to_image", side_effect=AssertionError("must never call unbounded fig.to_image")):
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
        elapsed = time.monotonic() - t0

        assert elapsed < 1.5, f"PDF hung on Chrome startup for {elapsed:.2f}s"
        assert len(created) == 1
        assert created[0].closed is True
        assert created[0].subprocess.killed is True
        assert '<section id="charts">' in html
        charts_section = html[
            html.index('<section id="charts">') : html.index("</section>", html.index('<section id="charts">'))
        ]
        assert charts_section.count("data:image/png;base64,") == 0
        assert "omitted" in charts_section.lower()

    def test_hang_in_render_keeps_completed_omits_rest_and_kills_chrome(self, monkeypatch):
        """If chart 2 hangs, chart 1 is kept, Chrome is killed, remaining charts are omitted with a visible PDF note."""
        import kaleido

        from app.reports.pdf_generator import PDFReportGenerator, ReportConfig

        created: list[object] = []

        class _MidBatchHangKaleido:
            def __init__(self, **kwargs):
                self.subprocess = _FakeSubprocess(alive=True)
                self.closed = False
                self.calls = 0
                created.append(self)

            async def __aenter__(self):
                return self

            async def calc_fig(self, fig, opts=None, topojson=None):
                self.calls += 1
                if self.calls == 1:
                    return b"\x89PNG-first-chart-ok"
                await asyncio.sleep(10)
                return b"\x89PNG-never"

            async def close(self):
                self.closed = True

        monkeypatch.setattr(C, "KALEIDO_START_TIMEOUT_SECONDS", 1.0)
        monkeypatch.setattr(C, "KALEIDO_RENDER_TIMEOUT_SECONDS", 0.15)
        monkeypatch.setattr(C, "KALEIDO_CLOSE_TIMEOUT_SECONDS", 0.2)
        monkeypatch.setattr(kaleido, "Kaleido", _MidBatchHangKaleido)

        features = {
            "flows": [
                {"src": "10.0.0.1", "dst": "8.8.8.8", "dport": 443, "proto": "TCP", "count": 10, "ts": 1_700_000_000},
                {"src": "10.0.0.2", "dst": "1.1.1.1", "dport": 53, "proto": "UDP", "count": 5, "ts": 1_700_000_060},
            ],
            "artifacts": {"ips": ["8.8.8.8", "1.1.1.1"], "domains": [], "urls": [], "hashes": [], "ja3": []},
        }

        t0 = time.monotonic()
        with patch.object(go.Figure, "to_image", side_effect=AssertionError("must never call unbounded fig.to_image")):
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
        elapsed = time.monotonic() - t0

        assert elapsed < 1.5, f"PDF hung on chart render for {elapsed:.2f}s"
        assert len(created) == 1
        assert created[0].closed is True
        assert created[0].subprocess.killed is True
        charts_section = html[
            html.index('<section id="charts">') : html.index("</section>", html.index('<section id="charts">'))
        ]
        assert charts_section.count("data:image/png;base64,") == 1
        assert "omitted" in charts_section.lower()

    def test_timed_out_report_followed_by_normal_report_still_renders(self, monkeypatch):
        """A timed-out first report must never poison a subsequent report's private Kaleido instance."""
        import kaleido

        run_index = {"n": 0}
        instances: list[object] = []

        class _FlakyThenHealthyKaleido:
            def __init__(self, **kwargs):
                run_index["n"] += 1
                self.run_no = run_index["n"]
                self.subprocess = _FakeSubprocess(alive=True)
                self.closed = False
                instances.append(self)

            async def __aenter__(self):
                return self

            async def calc_fig(self, fig, opts=None, topojson=None):
                if self.run_no == 1:
                    await asyncio.sleep(10)
                title = fig.get("layout", {}).get("title", {}).get("text", "chart")
                return f"PNG-run{self.run_no}-{title}".encode()

            async def close(self):
                self.closed = True
                if self.run_no == 1:
                    # Simulate a slow close on the wedged first instance too.
                    await asyncio.sleep(10)

        monkeypatch.setattr(C, "KALEIDO_START_TIMEOUT_SECONDS", 1.0)
        monkeypatch.setattr(C, "KALEIDO_RENDER_TIMEOUT_SECONDS", 0.15)
        monkeypatch.setattr(C, "KALEIDO_CLOSE_TIMEOUT_SECONDS", 0.15)
        monkeypatch.setattr(kaleido, "Kaleido", _FlakyThenHealthyKaleido)

        specs1 = [chart_images.ChartSpec(title="A", fig=go.Figure(layout={"title": "first"}))]
        specs2 = [
            chart_images.ChartSpec(title="B1", fig=go.Figure(layout={"title": "second-1"})),
            chart_images.ChartSpec(title="B2", fig=go.Figure(layout={"title": "second-2"})),
        ]

        res1 = chart_images.render_charts_batch(specs1)
        assert res1.data_uris == [None]
        assert res1.omitted_count == 1
        assert res1.error is not None
        assert instances[0].subprocess.killed is True

        res2 = chart_images.render_charts_batch(specs2)
        assert res2.omitted_count == 0
        assert res2.error is None
        decoded = [base64.b64decode(uri.split(",", 1)[1]) for uri in res2.data_uris if uri]
        assert decoded == [b"PNG-run2-second-1", b"PNG-run2-second-2"]
        assert instances[1].closed is True

    def test_two_concurrent_reports_use_private_instances_and_never_swap_charts(self, monkeypatch):
        """Concurrent PDFs each get their own private Kaleido instance and receive only their own charts."""
        import kaleido

        barrier = threading.Barrier(2)
        instances: list[object] = []
        inst_lock = threading.Lock()

        class _ConcurrentPrivateKaleido:
            def __init__(self, **kwargs):
                self.subprocess = _FakeSubprocess(alive=False)
                self.closed = False
                with inst_lock:
                    instances.append(self)

            async def __aenter__(self):
                return self

            async def calc_fig(self, fig, opts=None, topojson=None):
                label = fig["layout"]["title"]["text"]
                # Force both concurrent reports to overlap inside calc_fig simultaneously.
                if label.endswith("-0"):
                    await asyncio.to_thread(barrier.wait, 2.0)
                await asyncio.sleep(0.02 if label.startswith("A") else 0.005)
                return f"PNG-{label}".encode()

            async def close(self):
                self.closed = True

        monkeypatch.setattr(kaleido, "Kaleido", _ConcurrentPrivateKaleido)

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
        t_a.join(timeout=5)
        t_b.join(timeout=5)

        assert errors == []
        assert len(instances) == 2, "each concurrent PDF must have its own private Kaleido instance"
        assert all(inst.closed for inst in instances)
        assert results == {
            "A": [b"PNG-A-0", b"PNG-A-1", b"PNG-A-2"],
            "B": [b"PNG-B-0", b"PNG-B-1", b"PNG-B-2"],
        }
