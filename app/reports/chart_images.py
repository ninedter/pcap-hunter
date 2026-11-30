"""Render Plotly figures to base64-encoded PNG images for PDF embedding.

Each PDF batch is rendered inside an isolated child process
(``chart_render_worker.py``) placed in its own OS process group
(``start_new_session=True`` on POSIX):

* One child launches one ``kaleido.Kaleido(n=1)`` Chrome instance for all charts
  in that PDF using only Kaleido's public API.
* Concurrent PDF requests run in independent child processes (zero shared state).
* On timeout or error, the parent kills the entire child process group
  (``os.killpg(..., SIGKILL)`` on POSIX, ``proc.kill()`` elsewhere) so Chrome
  and its helper processes cannot survive even a synchronous stall during
  startup, rendering, or teardown.
"""

from __future__ import annotations

import base64
import html as _html
import json
import os
import signal
import subprocess
import sys
import time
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

_WORKER_SCRIPT = Path(__file__).resolve().with_name("chart_render_worker.py")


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
    """One chart to render as part of a child-process Kaleido batch."""

    title: str
    fig: "go.Figure | dict[str, Any] | None"
    alt: str = ""
    width: int = 900
    height: int = 450
    scale: float = 2.0
    css_class: str = "report-chart"


@dataclass(frozen=True)
class ChartBatchResult:
    """Result of rendering a sequence of charts in one child-process batch."""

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
# Child-process batch rendering
# ---------------------------------------------------------------------------


def kaleido_installed() -> bool:
    """Return True when the kaleido package is importable (no browser launch)."""
    try:
        import kaleido  # noqa: F401
    except ImportError:
        return False
    return True


def _worker_command() -> list[str]:
    """Isolated Python command invoking the standalone chart render worker."""
    return [sys.executable, "-I", str(_WORKER_SCRIPT)]


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Kill the worker and every descendant in its process group, then reap."""
    pgid: int | None = None
    if os.name == "posix":
        pgid = proc.pid  # start_new_session=True makes proc.pid the process group id
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            proc.kill()
        except OSError:
            pass

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover - unkillable child
        pass

    if os.name == "posix" and pgid is not None:
        # Wait briefly for killed grandchildren (Chrome helpers) to clear the group
        # so no process from this batch remains alive when we return. On macOS/BSD,
        # killpg(pgid, 0) can transiently raise PermissionError while a killed
        # grandchild is exiting / being reaped by PID 1; keep polling until ESRCH.
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                break
            except PermissionError:
                time.sleep(0.02)
                continue
            except OSError:
                break
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                break
            except OSError:
                pass
            time.sleep(0.02)


def _serialize_batch_payload(specs: Sequence[ChartSpec], non_none_indices: list[int]) -> bytes:
    """Encode the chart batch request as UTF-8 JSON using Plotly's JSON encoder."""
    import plotly.io as pio
    from plotly.io._utils import validate_coerce_fig_to_dict
    from plotly.utils import PlotlyJSONEncoder

    kaleido_kwargs: dict[str, Any] = {
        "n": 1,
        "timeout": float(C.KALEIDO_RENDER_TIMEOUT_SECONDS),
        "mathjax": pio.defaults.mathjax if pio.defaults.mathjax else False,
    }
    if pio.defaults.plotlyjs:
        kaleido_kwargs["plotlyjs"] = pio.defaults.plotlyjs
    if pio.defaults.headers:
        kaleido_kwargs["headers"] = pio.defaults.headers

    charts = [
        {
            "index": idx,
            "fig": validate_coerce_fig_to_dict(specs[idx].fig, True),
            "opts": {
                "format": "png",
                "width": specs[idx].width,
                "height": specs[idx].height,
                "scale": specs[idx].scale,
            },
        }
        for idx in non_none_indices
    ]
    payload = {
        "kaleido_kwargs": kaleido_kwargs,
        "topojson": pio.defaults.topojson,
        "charts": charts,
    }
    return json.dumps(payload, cls=PlotlyJSONEncoder).encode("utf-8")


def _parse_worker_stdout(
    stdout_bytes: bytes | None,
    *,
    uris: list[str | None],
    require_newline: bool,
) -> str | None:
    """Parse newline-delimited JSON chart records from worker stdout."""
    if not stdout_bytes:
        return None
    worker_error: str | None = None
    for raw_line in stdout_bytes.splitlines(keepends=True):
        if require_newline and not raw_line.endswith(b"\n"):
            continue
        text = raw_line.strip()
        if not text:
            continue
        try:
            record = json.loads(text)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        idx = record.get("index")
        if not isinstance(idx, int) or not (0 <= idx < len(uris)):
            continue
        png_b64 = record.get("png_b64")
        if isinstance(png_b64, str) and png_b64:
            uris[idx] = f"data:image/png;base64,{png_b64}"
        elif record.get("error"):
            worker_error = str(record["error"])
    return worker_error


def render_charts_batch(specs: Sequence[ChartSpec]) -> ChartBatchResult:
    """Render a batch of figures in one isolated child process.

    Spawns ``chart_render_worker.py`` in its own process group with a bounded
    total timeout (``app.config.KALEIDO_BATCH_TIMEOUT_SECONDS``). On timeout or
    worker failure, kills the entire process group so Chrome cannot leak, keeps
    any complete charts already emitted, and reports ``omitted_count`` +
    ``error`` for the caller.

    Args:
        specs: Ordered chart specifications to render.

    Returns:
        ``ChartBatchResult`` with parallel ``data_uris`` and ``img_tags``,
        plus ``omitted_count`` and ``error`` when any chart failed or timed out.
    """
    specs_list = list(specs)
    if not specs_list:
        return ChartBatchResult(data_uris=[], img_tags=[], omitted_count=0, error=None)

    non_none_indices = [idx for idx, spec in enumerate(specs_list) if spec.fig is not None]
    if not non_none_indices:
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
            omitted_count=len(non_none_indices),
            error="kaleido not installed",
        )

    uris: list[str | None] = [None] * len(specs_list)
    try:
        payload_bytes = _serialize_batch_payload(specs_list, non_none_indices)
    except Exception as exc:
        logger.warning("Could not serialize chart batch payload: %s", exc)
        return ChartBatchResult(
            data_uris=uris,
            img_tags=[""] * len(specs_list),
            omitted_count=len(non_none_indices),
            error=f"chart serialization failed: {exc}",
        )

    total_timeout_s = float(C.KALEIDO_BATCH_TIMEOUT_SECONDS)
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(_worker_command(), **popen_kwargs)
    except Exception as exc:
        logger.warning("Could not launch chart render worker: %s", exc)
        return ChartBatchResult(
            data_uris=uris,
            img_tags=[""] * len(specs_list),
            omitted_count=len(non_none_indices),
            error=f"chart worker launch failed: {exc}",
        )

    timed_out = False
    stdout_bytes: bytes | None = None
    stderr_bytes: bytes | None = None
    error_msg: str | None = None

    try:
        stdout_bytes, stderr_bytes = proc.communicate(input=payload_bytes, timeout=total_timeout_s)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout_bytes = exc.output if isinstance(exc.output, bytes) else None
        error_msg = f"chart renderer timed out after {total_timeout_s}s"
        logger.warning("Chart render worker timed out after %ss; killing process group %s", total_timeout_s, proc.pid)
        _kill_process_group(proc)
    except Exception as exc:
        error_msg = f"chart worker failed: {exc}"
        logger.warning("Chart render worker failed unexpectedly: %s", exc)
        _kill_process_group(proc)
    finally:
        if proc.poll() is None:
            _kill_process_group(proc)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    worker_error = _parse_worker_stdout(stdout_bytes, uris=uris, require_newline=timed_out)
    if error_msg is None and worker_error:
        error_msg = f"chart render failed: {worker_error}"
    elif error_msg is None and proc.returncode not in (0, None):
        stderr_tail = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()[-400:]
        logger.warning("Chart render worker exited with code %s: %s", proc.returncode, stderr_tail or "no stderr")
        error_msg = f"chart renderer exited with code {proc.returncode}"

    omitted = sum(1 for idx in non_none_indices if uris[idx] is None)
    tags = [_build_img_tag(uri, alt=spec.alt, css_class=spec.css_class) for spec, uri in zip(specs_list, uris)]
    return ChartBatchResult(data_uris=uris, img_tags=tags, omitted_count=omitted, error=error_msg)


# ---------------------------------------------------------------------------
# Availability check — bounded through the child-process worker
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
