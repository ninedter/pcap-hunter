"""Render Plotly figures to base64-encoded PNG images for PDF embedding.

WeasyPrint can embed ``<img src="data:image/png;base64,..." />`` directly,
which lets us include the dashboard's charts in the PDF report. Rendering uses
private per-batch ``kaleido.Kaleido(n=1)`` instances running on dedicated
threads with isolated event loops and bounded ``asyncio.wait_for`` timeouts:

* Each PDF launches at most one headless Chrome process for all of its charts.
* Concurrent PDF requests own separate instances (no shared queues or locks).
* Startup, per-chart rendering, and teardown are strictly bounded; on any
  timeout or failure the private instance is cancelled and Chrome is killed,
  and callers omit remaining charts instead of calling unbounded ``fig.to_image()``.
"""

from __future__ import annotations

import asyncio
import base64
import html as _html
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from app import config as C
from app.utils.logger import get_logger

if TYPE_CHECKING:
    import plotly.graph_objects as go

logger = get_logger(__name__)


def _configure_offline_rendering() -> None:
    import plotly.io as pio

    directory = Path(__file__).resolve().parents[1] / "assets" / "topojson"
    pio.defaults.topojson = directory.as_uri() + "/"
    pio.defaults.mathjax = None


_configure_offline_rendering()


# ---------------------------------------------------------------------------
# Batch specification and outcome dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChartSpec:
    """One chart to render as part of a private Kaleido batch."""

    title: str
    fig: "go.Figure | dict[str, Any] | None"
    alt: str = ""
    width: int = 900
    height: int = 450
    scale: float = 2.0
    css_class: str = "report-chart"


@dataclass(frozen=True)
class ChartBatchResult:
    """Result of rendering a sequence of charts in one private Kaleido instance."""

    data_uris: list[str | None]
    img_tags: list[str]
    omitted_count: int = 0
    error: str | None = None


def _build_img_tag(uri: str | None, *, alt: str = "", css_class: str = "report-chart") -> str:
    if not uri:
        return ""
    alt_attr = _html.escape(alt)
    return f'<img class="{css_class}" alt="{alt_attr}" src="{uri}" />'


# ---------------------------------------------------------------------------
# Private Kaleido instance execution (isolated event loop + bounded timeouts)
# ---------------------------------------------------------------------------


def kaleido_installed() -> bool:
    """Return True when the kaleido package is importable (no browser launch)."""
    try:
        import kaleido  # noqa: F401
    except ImportError:
        return False
    return True


async def _close_kaleido_safely(instance: Any, close_timeout_s: float) -> None:
    """Cancel lingering tasks, close the private Kaleido instance, and kill Chrome if alive."""
    for task in list(getattr(instance, "_main_render_coroutines", ()) or ()):
        if hasattr(task, "done") and not task.done():
            task.cancel()
    watchdog = getattr(instance, "_watch_dog_task", None)
    if watchdog is not None and hasattr(watchdog, "done") and not watchdog.done():
        watchdog.cancel()

    close_fn = getattr(instance, "close", None)
    if close_fn is not None:
        try:
            await asyncio.wait_for(close_fn(), timeout=close_timeout_s)
        except BaseException as exc:  # noqa: BLE001
            logger.warning("Private Kaleido close did not finish cleanly within %ss: %s", close_timeout_s, exc)

    # Guarantee Chrome cannot survive a cancelled open() or hung close().
    subproc = getattr(instance, "subprocess", None)
    if subproc is not None and getattr(subproc, "poll", lambda: 0)() is None:
        try:
            subproc.kill()
            subproc.wait(timeout=2)
        except Exception:  # pragma: no cover - best-effort OS cleanup
            pass

    tmp_dir = getattr(instance, "_html_tmp_dir", None)
    if tmp_dir is not None and hasattr(tmp_dir, "clean"):
        try:
            tmp_dir.clean()
        except Exception:  # pragma: no cover - already cleaned by close()
            pass


def _coerce_fig_dict(fig: Any) -> dict[str, Any]:
    from plotly.io._utils import validate_coerce_fig_to_dict

    return validate_coerce_fig_to_dict(fig, True)


async def _render_specs_async(
    specs: Sequence[ChartSpec],
    *,
    start_timeout_s: float,
    render_timeout_s: float,
    close_timeout_s: float,
) -> tuple[list[str | None], int, str | None]:
    """Render all non-None specs through one private ``kaleido.Kaleido(n=1)`` instance."""
    import kaleido
    import plotly.io as pio

    uris: list[str | None] = [None] * len(specs)
    non_none_indices = [idx for idx, spec in enumerate(specs) if spec.fig is not None]
    if not non_none_indices:
        return uris, 0, None

    kaleido_cls = getattr(kaleido, "Kaleido", None)
    if kaleido_cls is None:
        return uris, len(non_none_indices), "kaleido.Kaleido is unavailable"

    kaleido_kwargs: dict[str, Any] = {
        "n": 1,
        "timeout": render_timeout_s,
        "mathjax": pio.defaults.mathjax if pio.defaults.mathjax else False,
    }
    if pio.defaults.plotlyjs:
        kaleido_kwargs["plotlyjs"] = pio.defaults.plotlyjs
    if pio.defaults.headers:
        kaleido_kwargs["headers"] = pio.defaults.headers

    try:
        instance = kaleido_cls(**kaleido_kwargs)
    except Exception as exc:
        logger.warning("Could not initialize private Kaleido instance: %s", exc)
        return uris, len(non_none_indices), f"chart renderer unavailable: {exc}"

    omitted = 0
    error_msg: str | None = None
    try:
        try:
            await asyncio.wait_for(instance.__aenter__(), timeout=start_timeout_s)
        except TimeoutError:
            error_msg = f"chart renderer startup timed out after {start_timeout_s}s"
            logger.warning(
                "Private Kaleido startup timed out after %ss; omitting %d chart(s)",
                start_timeout_s,
                len(non_none_indices),
            )
            return uris, len(non_none_indices), error_msg
        except Exception as exc:
            error_msg = f"chart renderer startup failed: {exc}"
            logger.warning("Private Kaleido startup failed; omitting %d chart(s): %s", len(non_none_indices), exc)
            return uris, len(non_none_indices), error_msg

        topojson = pio.defaults.topojson
        for pos, idx in enumerate(non_none_indices):
            spec = specs[idx]
            try:
                fig_dict = _coerce_fig_dict(spec.fig)
                opts = {
                    "format": "png",
                    "width": spec.width,
                    "height": spec.height,
                    "scale": spec.scale,
                }
                png_bytes = await asyncio.wait_for(
                    instance.calc_fig(fig_dict, opts=opts, topojson=topojson),
                    timeout=render_timeout_s,
                )
                b64 = base64.b64encode(png_bytes).decode("ascii")
                uris[idx] = f"data:image/png;base64,{b64}"
            except TimeoutError:
                omitted = len(non_none_indices) - pos
                error_msg = f"chart render timed out after {render_timeout_s}s"
                logger.warning(
                    "Chart '%s' timed out after %ss; stopping private Kaleido instance and omitting %d chart(s)",
                    spec.title or spec.alt or f"#{idx}",
                    render_timeout_s,
                    omitted,
                )
                break
            except Exception as exc:
                omitted = len(non_none_indices) - pos
                error_msg = f"chart render failed: {exc}"
                logger.warning(
                    "Chart '%s' failed (%s); stopping private Kaleido instance and omitting %d chart(s)",
                    spec.title or spec.alt or f"#{idx}",
                    exc,
                    omitted,
                )
                break
    finally:
        await _close_kaleido_safely(instance, close_timeout_s)

    return uris, omitted, error_msg


def render_charts_batch(specs: Sequence[ChartSpec]) -> ChartBatchResult:
    """Render a batch of figures through one private Kaleido browser instance.

    Runs the private ``kaleido.Kaleido(n=1)`` async context manager on a
    dedicated thread with its own event loop. Startup, each chart render, and
    shutdown are bounded by ``app.config.KALEIDO_*_TIMEOUT_SECONDS``.

    Args:
        specs: Ordered chart specifications to render.

    Returns:
        ``ChartBatchResult`` with parallel ``data_uris`` and ``img_tags``,
        plus ``omitted_count`` and ``error`` when startup or rendering failed.
    """
    specs_list = list(specs)
    if not specs_list:
        return ChartBatchResult(data_uris=[], img_tags=[], omitted_count=0, error=None)

    non_none_count = sum(1 for s in specs_list if s.fig is not None)
    if non_none_count == 0:
        return ChartBatchResult(
            data_uris=[None] * len(specs_list),
            img_tags=[""] * len(specs_list),
            omitted_count=0,
            error=None,
        )

    if not kaleido_installed():
        return ChartBatchResult(
            data_uris=[None] * len(specs_list),
            img_tags=[""] * len(specs_list),
            omitted_count=non_none_count,
            error="kaleido not installed",
        )

    start_timeout_s = float(C.KALEIDO_START_TIMEOUT_SECONDS)
    render_timeout_s = float(C.KALEIDO_RENDER_TIMEOUT_SECONDS)
    close_timeout_s = float(C.KALEIDO_CLOSE_TIMEOUT_SECONDS)

    box: dict[str, Any] = {}

    def _runner() -> None:
        try:
            box["result"] = asyncio.run(
                _render_specs_async(
                    specs_list,
                    start_timeout_s=start_timeout_s,
                    render_timeout_s=render_timeout_s,
                    close_timeout_s=close_timeout_s,
                )
            )
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    worker = threading.Thread(target=_runner, name="kaleido-batch", daemon=True)
    worker.start()
    outer_timeout = start_timeout_s + (render_timeout_s * non_none_count) + close_timeout_s + 5.0
    worker.join(timeout=outer_timeout)

    if worker.is_alive():
        logger.warning("Private Kaleido batch thread exceeded outer budget (%.1fs)", outer_timeout)
        return ChartBatchResult(
            data_uris=[None] * len(specs_list),
            img_tags=[""] * len(specs_list),
            omitted_count=non_none_count,
            error=f"chart batch timed out after {outer_timeout:.1f}s",
        )

    if "error" in box:
        exc = box["error"]
        logger.warning("Private Kaleido batch failed unexpectedly: %s", exc)
        return ChartBatchResult(
            data_uris=[None] * len(specs_list),
            img_tags=[""] * len(specs_list),
            omitted_count=non_none_count,
            error=f"chart batch failed: {exc}",
        )

    uris, omitted, error_msg = box["result"]
    tags = [_build_img_tag(uri, alt=spec.alt, css_class=spec.css_class) for spec, uri in zip(specs_list, uris)]
    return ChartBatchResult(data_uris=uris, img_tags=tags, omitted_count=omitted, error=error_msg)


# ---------------------------------------------------------------------------
# Availability check — bounded through the private Kaleido path
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _kaleido_available() -> bool:
    """Return True when kaleido is importable and renders a tiny bounded probe."""
    if not kaleido_installed():
        return False
    try:
        import plotly.graph_objects as _go

        probe = render_charts_batch([ChartSpec(title="probe", fig=_go.Figure(), width=10, height=10, scale=1.0)])
        return bool(probe.data_uris and probe.data_uris[0])
    except Exception as exc:  # pragma: no cover - environmental
        logger.warning("kaleido unusable: %s", exc)
        return False


def charts_available() -> bool:
    """Report whether chart-to-image rendering is available in this env."""
    return _kaleido_available()


# ---------------------------------------------------------------------------
# Single-figure helpers (kept for standalone callers and tests)
# ---------------------------------------------------------------------------


def _is_real_plotly_figure(fig: Any) -> bool:
    return isinstance(fig, dict) or type(fig).__module__.startswith("plotly.")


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
    if _is_real_plotly_figure(fig):
        batch = render_charts_batch([ChartSpec(title="", fig=fig, width=width, height=height, scale=scale)])
        return batch.data_uris[0] if batch.data_uris else None
    try:
        png_bytes = fig.to_image(format="png", width=width, height=height, scale=scale)
        b64 = base64.b64encode(png_bytes).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception as exc:
        logger.warning("Chart render failed (%s): %s", type(fig).__name__, exc)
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
    """Convenience wrapper: return a full ``<img>`` tag or empty string."""
    uri = figure_to_data_uri(fig, width=width, height=height, scale=scale)
    return _build_img_tag(uri, alt=alt, css_class=css_class)
