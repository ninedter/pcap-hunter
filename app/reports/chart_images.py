"""Render Plotly figures to base64-encoded PNG images for PDF embedding.

WeasyPrint can embed ``<img src="data:image/png;base64,..." />`` directly,
which lets us include the dashboard's charts in the PDF report without
needing a browser. The rendering itself is done by ``kaleido``, a
pure-Python Plotly dependency.

If ``kaleido`` is missing, the helpers return ``None`` so callers can
render the PDF without charts rather than crashing.
"""

from __future__ import annotations

import base64
import threading
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING

from app.utils.logger import get_logger

if TYPE_CHECKING:
    import plotly.graph_objects as go

logger = get_logger(__name__)

_session_lock = threading.RLock()
_session_depth = 0
_server_started = False


def _configure_offline_rendering():
    import plotly.io as pio

    directory = Path(__file__).resolve().parents[1] / "assets" / "topojson"
    pio.defaults.topojson = directory.as_uri() + "/"
    pio.defaults.mathjax = None


_configure_offline_rendering()


# ---------------------------------------------------------------------------
# Availability check — done once at import time
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _kaleido_available() -> bool:
    """Return True when kaleido is importable and usable."""
    try:
        import kaleido  # noqa: F401
    except ImportError:
        return False
    # Plotly uses kaleido via .to_image(); verify that path actually works.
    # We don't pass engine="kaleido" explicitly — that argument is being
    # removed in kaleido 1.x and kaleido is the default renderer anyway.
    try:
        import plotly.graph_objects as _go

        fig = _go.Figure()
        fig.to_image(format="png", width=10, height=10)
        return True
    except Exception as e:  # pragma: no cover - environmental
        logger.warning("kaleido unusable: %s", e)
        return False


def charts_available() -> bool:
    """Report whether chart-to-image rendering is available in this env."""
    return _kaleido_available()


# ---------------------------------------------------------------------------
# Shared browser session for multi-chart rendering (kaleido 1.x sync server)
# ---------------------------------------------------------------------------


def _start_kaleido_server() -> bool:
    """Start kaleido's shared sync server so N charts reuse one Chrome process."""
    try:
        import kaleido
    except ImportError:
        return False

    start_fn = getattr(kaleido, "start_sync_server", None)
    stop_fn = getattr(kaleido, "stop_sync_server", None)
    if start_fn is None or stop_fn is None:
        return False

    try:
        import plotly.io as pio

        server_kwargs: dict[str, object] = {
            "n": 1,
            "silence_warnings": True,
            "mathjax": pio.defaults.mathjax if pio.defaults.mathjax else False,
        }
        if pio.defaults.plotlyjs:
            server_kwargs["plotlyjs"] = pio.defaults.plotlyjs
        if pio.defaults.headers:
            server_kwargs["headers"] = pio.defaults.headers
        start_fn(**server_kwargs)
        return True
    except Exception as e:
        logger.warning("Could not start kaleido sync server; falling back to per-figure rendering: %s", e)
        return False


def _stop_kaleido_server() -> None:
    """Stop kaleido's shared sync server, logging and swallowing teardown errors."""
    try:
        import kaleido

        stop_fn = getattr(kaleido, "stop_sync_server", None)
        if stop_fn is not None:
            stop_fn(silence_warnings=True)
    except Exception as e:
        logger.warning("Failed to stop kaleido sync server cleanly: %s", e)


@contextmanager
def chart_render_session() -> Iterator[None]:
    """Render multiple Plotly figures through a single kaleido browser session.

    Starts kaleido's sync server on entry (when kaleido is available) and stops
    it on exit — even if rendering raises. Nested or concurrent callers share
    the active session via a reference count. If the sync server cannot be
    started, callers transparently fall back to per-figure rendering.
    """
    global _session_depth, _server_started

    if not _kaleido_available():
        yield
        return

    with _session_lock:
        if _session_depth == 0:
            _server_started = _start_kaleido_server()
        _session_depth += 1

    try:
        yield
    finally:
        with _session_lock:
            _session_depth = max(0, _session_depth - 1)
            if _session_depth == 0 and _server_started:
                _server_started = False
                _stop_kaleido_server()


# ---------------------------------------------------------------------------
# Figure → base64 PNG
# ---------------------------------------------------------------------------


def figure_to_data_uri(
    fig: "go.Figure | None",
    *,
    width: int = 900,
    height: int = 450,
    scale: float = 2.0,
) -> str | None:
    """Render a Plotly figure to a ``data:image/png;base64,...`` URI.

    Args:
        fig: The Plotly figure to render. ``None`` is tolerated and yields
            ``None`` (caller can skip the chart).
        width: Image width in pixels.
        height: Image height in pixels.
        scale: Device pixel ratio (2.0 keeps the image crisp in PDFs).

    Returns:
        A ``data:image/png;base64,<payload>`` string, or ``None`` if
        kaleido is unavailable or rendering fails.
    """
    if fig is None or not _kaleido_available():
        return None
    try:
        if _server_started:
            with warnings.catch_warnings():
                warnings.filterwarnings(
                    "ignore",
                    message=r"The kopts argument is ignored if using a server\.",
                    category=UserWarning,
                )
                png_bytes = fig.to_image(format="png", width=width, height=height, scale=scale)
        else:
            png_bytes = fig.to_image(format="png", width=width, height=height, scale=scale)
        b64 = base64.b64encode(png_bytes).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception as e:
        logger.warning("Chart render failed (%s): %s", type(fig).__name__, e)
        return None


def figure_to_img_tag(
    fig: "go.Figure | None",
    *,
    alt: str = "",
    width: int = 900,
    height: int = 450,
    scale: float = 2.0,
    css_class: str = "report-chart",
) -> str:
    """Convenience wrapper: return a full ``<img>`` tag or empty string.

    Useful inside PDF render methods so they don't each have to construct
    the tag. If rendering fails, returns an empty string so the caller
    can append safely without conditional logic.
    """
    uri = figure_to_data_uri(fig, width=width, height=height, scale=scale)
    if not uri:
        return ""
    import html as _html

    alt_attr = _html.escape(alt)
    return f'<img class="{css_class}" alt="{alt_attr}" src="{uri}" />'
