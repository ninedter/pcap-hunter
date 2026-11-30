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
import time
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

from app.utils.logger import get_logger

if TYPE_CHECKING:
    import plotly.graph_objects as go

logger = get_logger(__name__)

_T = TypeVar("_T")

# Bounded waits for kaleido 1.x's background sync server so a dead or hung
# Chrome process never wedges a PDF export request.
KALEIDO_START_TIMEOUT_SECONDS = 20.0
KALEIDO_RENDER_TIMEOUT_SECONDS = 30.0
KALEIDO_STOP_TIMEOUT_SECONDS = 5.0

# Single process-wide lock serializing session start/stop AND every render call.
# Kaleido 1.5's GlobalKaleidoServer uses one shared task queue and one shared
# return queue without caller correlation, so concurrent calls can swap images
# across PDF reports unless serialized here.
_kaleido_lock = threading.RLock()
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


def _run_with_timeout(
    fn: Callable[[], _T],
    timeout_s: float,
    *,
    watch_server: object | None = None,
) -> _T:
    """Run ``fn()`` in a daemon worker thread with a bounded wait.

    If ``watch_server`` is Kaleido's ``GlobalKaleidoServer``, exit early when its
    background server thread dies (e.g. ``Kaleido.__aenter__()`` raised) instead
    of waiting for the full timeout.
    """
    box: dict[str, object] = {}
    done = threading.Event()

    def _target() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc
        finally:
            done.set()

    worker = threading.Thread(target=_target, name="kaleido-call", daemon=True)
    worker.start()

    deadline = time.monotonic() + max(0.0, float(timeout_s))
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"kaleido operation timed out after {timeout_s}s")
        if done.wait(timeout=min(0.05, remaining)):
            break
        if watch_server is not None:
            srv_thread = getattr(watch_server, "_thread", None)
            if srv_thread is not None and not srv_thread.is_alive():
                if done.wait(timeout=0.05):
                    break
                raise RuntimeError("kaleido sync server thread exited unexpectedly")

    if "error" in box:
        raise box["error"]  # type: ignore[misc]
    return box["value"]  # type: ignore[return-value]


def _probe_kaleido_server(kaleido_mod: object, timeout_s: float) -> None:
    """Confirm the started sync server actually renders a tiny figure before use."""
    server = getattr(kaleido_mod, "_global_server", None)
    calc_fn = getattr(kaleido_mod, "calc_fig_sync", None)
    if server is None or calc_fn is None or not getattr(server, "is_running", lambda: False)():
        return

    _run_with_timeout(
        lambda: calc_fn({"data": [], "layout": {}}, opts={"format": "png", "width": 10, "height": 10}),
        timeout_s,
        watch_server=server,
    )


def _start_kaleido_server() -> bool:
    """Start kaleido's shared sync server and verify readiness within a timeout."""
    try:
        import kaleido
    except ImportError:
        return False

    start_fn = getattr(kaleido, "start_sync_server", None)
    stop_fn = getattr(kaleido, "stop_sync_server", None)
    if start_fn is None or stop_fn is None:
        return False

    started = False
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
        started = True
        _probe_kaleido_server(kaleido, KALEIDO_START_TIMEOUT_SECONDS)
        return True
    except Exception as e:
        logger.warning("Could not start kaleido sync server; falling back to per-figure rendering: %s", e)
        if started:
            _stop_kaleido_server()
        return False


def _stop_kaleido_server(timeout_s: float | None = None) -> None:
    """Stop kaleido's shared sync server within a bounded timeout."""
    try:
        import kaleido
    except ImportError:
        return

    stop_fn = getattr(kaleido, "stop_sync_server", None)
    if stop_fn is None:
        return

    wait_s = KALEIDO_STOP_TIMEOUT_SECONDS if timeout_s is None else timeout_s
    server = getattr(kaleido, "_global_server", None)
    try:
        _run_with_timeout(lambda: stop_fn(silence_warnings=True), wait_s)
    except Exception as e:
        logger.warning("Failed to stop kaleido sync server cleanly: %s", e)
        # If the server thread is wedged, mark the singleton stopped so future
        # per-figure calls use oneshot_async_run instead of blocking forever.
        if server is not None and getattr(server, "_initialized", False):
            server._initialized = False


@contextmanager
def chart_render_session() -> Iterator[None]:
    """Render multiple Plotly figures through a single kaleido browser session.

    Starts kaleido's sync server on entry (when kaleido is available), verifies
    readiness within ``KALEIDO_START_TIMEOUT_SECONDS``, and stops it on exit —
    even if rendering raises. Nested or concurrent callers share the active
    session via a reference count, and every render call is serialized on a
    process-wide lock so concurrent reports cannot swap images. If the sync
    server cannot start or becomes unresponsive, it is safely torn down and
    callers fall back to per-figure rendering.
    """
    global _session_depth, _server_started

    if not _kaleido_available():
        yield
        return

    with _kaleido_lock:
        if _session_depth == 0:
            _server_started = _start_kaleido_server()
        _session_depth += 1

    try:
        yield
    finally:
        with _kaleido_lock:
            _session_depth = max(0, _session_depth - 1)
            if _session_depth == 0 and _server_started:
                _server_started = False
                _stop_kaleido_server()


# ---------------------------------------------------------------------------
# Figure → base64 PNG
# ---------------------------------------------------------------------------


def _render_png_via_fig(fig: "go.Figure", *, width: int, height: int, scale: float) -> bytes:
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=r"The kopts argument is ignored if using a server\.",
            category=UserWarning,
        )
        return fig.to_image(format="png", width=width, height=height, scale=scale)


def _render_figure_locked(fig: "go.Figure", *, width: int, height: int, scale: float) -> str | None:
    """Render one figure while holding ``_kaleido_lock``."""
    global _server_started

    if _server_started:
        server = None
        try:
            import kaleido

            cand = getattr(kaleido, "_global_server", None)
            if cand is not None and getattr(cand, "is_running", lambda: False)():
                server = cand
        except ImportError:
            pass

        try:
            png_bytes = _run_with_timeout(
                lambda: _render_png_via_fig(fig, width=width, height=height, scale=scale),
                KALEIDO_RENDER_TIMEOUT_SECONDS,
                watch_server=server,
            )
            b64 = base64.b64encode(png_bytes).decode("ascii")
            return f"data:image/png;base64,{b64}"
        except TimeoutError as e:
            logger.warning("Chart render timed out (%s): %s", type(fig).__name__, e)
            _server_started = False
            _stop_kaleido_server()
            return None
        except Exception as e:
            srv_thread = getattr(server, "_thread", None) if server is not None else None
            if srv_thread is not None and not srv_thread.is_alive():
                logger.warning("kaleido sync server died during render; falling back to per-figure render: %s", e)
                _server_started = False
                _stop_kaleido_server()
                # Fall through to one per-figure fallback attempt below.
            else:
                logger.warning("Chart render failed (%s): %s", type(fig).__name__, e)
                return None

    try:
        png_bytes = fig.to_image(format="png", width=width, height=height, scale=scale)
        b64 = base64.b64encode(png_bytes).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception as e:
        logger.warning("Chart render failed (%s): %s", type(fig).__name__, e)
        return None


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
    with _kaleido_lock:
        return _render_figure_locked(fig, width=width, height=height, scale=scale)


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
