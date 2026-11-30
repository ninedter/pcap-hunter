"""Tests for the Plotly-to-PNG chart helper used by the PDF report."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import plotly.graph_objects as go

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
        # Verify the base64 content round-trips back to our bytes
        import base64

        payload = uri.split(",", 1)[1]
        assert base64.b64decode(payload) == b"\x89PNG\r\n\x1a\nfakebytes"
        # Verify width/height/scale were forwarded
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


class TestChartRenderSession:
    """Single kaleido sync-server lifecycle across multiple chart renders (B15)."""

    def test_one_server_start_and_stop_for_many_charts(self):
        import kaleido

        figs = [MagicMock(spec=go.Figure) for _ in range(5)]
        for idx, fig in enumerate(figs):
            fig.to_image.return_value = f"\x89PNGchart{idx}".encode()

        with (
            patch.object(chart_images, "_kaleido_available", return_value=True),
            patch.object(kaleido, "start_sync_server") as start_mock,
            patch.object(kaleido, "stop_sync_server") as stop_mock,
        ):
            with chart_images.chart_render_session():
                uris = [chart_images.figure_to_data_uri(fig, width=400, height=200) for fig in figs]

        assert all(uri and uri.startswith("data:image/png;base64,") for uri in uris)
        start_mock.assert_called_once()
        stop_mock.assert_called_once()

    def test_server_stopped_even_on_exception(self):
        import kaleido
        import pytest

        with (
            patch.object(chart_images, "_kaleido_available", return_value=True),
            patch.object(kaleido, "start_sync_server") as start_mock,
            patch.object(kaleido, "stop_sync_server") as stop_mock,
        ):
            with pytest.raises(RuntimeError, match="render exploded"):
                with chart_images.chart_render_session():
                    raise RuntimeError("render exploded")

        start_mock.assert_called_once()
        stop_mock.assert_called_once()

    def test_falls_back_to_per_figure_when_server_start_fails(self):
        import kaleido

        fig = MagicMock(spec=go.Figure)
        fig.to_image.return_value = b"\x89PNGfallback"

        with (
            patch.object(chart_images, "_kaleido_available", return_value=True),
            patch.object(
                kaleido, "start_sync_server", side_effect=RuntimeError("chrome failed to start")
            ) as start_mock,
            patch.object(kaleido, "stop_sync_server") as stop_mock,
        ):
            with chart_images.chart_render_session():
                uri = chart_images.figure_to_data_uri(fig)

        assert uri is not None and uri.startswith("data:image/png;base64,")
        fig.to_image.assert_called_once()
        start_mock.assert_called_once()
        stop_mock.assert_not_called()

    def test_nested_sessions_start_and_stop_once(self):
        import kaleido

        with (
            patch.object(chart_images, "_kaleido_available", return_value=True),
            patch.object(kaleido, "start_sync_server") as start_mock,
            patch.object(kaleido, "stop_sync_server") as stop_mock,
        ):
            with chart_images.chart_render_session():
                with chart_images.chart_render_session():
                    assert start_mock.call_count == 1
                assert stop_mock.call_count == 0
            assert stop_mock.call_count == 1

    def test_skips_server_when_kaleido_unavailable(self):
        import kaleido

        with (
            patch.object(chart_images, "_kaleido_available", return_value=False),
            patch.object(kaleido, "start_sync_server") as start_mock,
            patch.object(kaleido, "stop_sync_server") as stop_mock,
        ):
            with chart_images.chart_render_session():
                pass

        start_mock.assert_not_called()
        stop_mock.assert_not_called()

    def test_pdf_generator_renders_all_charts_in_one_session(self):
        import kaleido

        from app.reports.pdf_generator import PDFReportGenerator, ReportConfig

        features = {
            "flows": [
                {"src": "10.0.0.1", "dst": "8.8.8.8", "dport": 443, "proto": "TCP", "count": 10, "ts": 1_700_000_000},
                {"src": "10.0.0.2", "dst": "1.1.1.1", "dport": 53, "proto": "UDP", "count": 5, "ts": 1_700_000_060},
            ],
            "artifacts": {"ips": ["8.8.8.8", "1.1.1.1"], "domains": [], "urls": [], "hashes": [], "ja3": []},
        }

        with (
            patch.object(chart_images, "_kaleido_available", return_value=True),
            patch.object(kaleido, "start_sync_server") as start_mock,
            patch.object(kaleido, "stop_sync_server") as stop_mock,
            patch.object(go.Figure, "to_image", return_value=b"\x89PNGfakechart") as to_image_mock,
        ):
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

        assert html.count("data:image/png;base64,") >= 5
        assert to_image_mock.call_count >= 5
        start_mock.assert_called_once()
        stop_mock.assert_called_once()
