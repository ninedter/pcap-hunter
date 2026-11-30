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


def _parse_proc_stat(raw: str) -> tuple[str, int, int] | None:
    """Read state, parent PID and process group from Linux proc stat text."""
    # The command name is parenthesized and may itself contain spaces or ')'.
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 1 :].split()
    if len(fields) < 3:
        return None
    try:
        return fields[0], int(fields[1]), int(fields[2])
    except ValueError:
        return None


def _read_proc_pid_ppid_pairs(proc_dir: Path = Path("/proc")) -> list[tuple[int, int]]:
    """Scan Linux ``/proc/<pid>/stat`` for ``(pid, ppid)`` pairs without shelling out to ``ps``."""
    pairs: list[tuple[int, int]] = []
    try:
        entries = list(proc_dir.iterdir())
    except OSError:
        return pairs

    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        stat = _parse_proc_stat(raw)
        if stat is None:
            continue
        pairs.append((int(entry.name), stat[1]))
    return pairs


def _list_pid_ppid_pairs() -> list[tuple[int, int]]:
    """Return ``(pid, ppid)`` pairs on POSIX: ``/proc`` on Linux, ``ps`` elsewhere."""
    proc_dir = Path("/proc")
    if proc_dir.is_dir():
        return _read_proc_pid_ppid_pairs(proc_dir)

    pairs: list[tuple[int, int]] = []
    try:
        res = subprocess.run(
            ["ps", "-A", "-o", "pid=,ppid="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return pairs

    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            pairs.append((int(parts[0]), int(parts[1])))
        except ValueError:
            continue
    return pairs


def _collect_descendant_pids(root_pid: int, *, pairs: list[tuple[int, int]] | None = None) -> list[int]:
    """Walk the process tree from ``root_pid`` and return all descendant PIDs."""
    by_ppid: dict[int, list[int]] = {}
    for pid, ppid in _list_pid_ppid_pairs() if pairs is None else pairs:
        by_ppid.setdefault(ppid, []).append(pid)

    descendants: list[int] = []
    seen = {root_pid}
    queue = list(by_ppid.get(root_pid, ()))
    while queue:
        pid = queue.pop(0)
        if pid in seen:
            continue
        seen.add(pid)
        descendants.append(pid)
        queue.extend(by_ppid.get(pid, ()))
    return descendants


def _signal_pgid(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _signal_pid(pid: int, sig: int) -> None:
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _pid_is_alive(pid: int) -> bool:
    """Check PID liveness, treating an unreaped Linux zombie as dead."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False

    if sys.platform == "linux":
        proc_dir = Path("/proc")
        if not (proc_dir / "self" / "stat").is_file():
            return True
        try:
            stat = _parse_proc_stat((proc_dir / str(pid) / "stat").read_text(encoding="utf-8"))
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if stat is not None and stat[0] in {"Z", "X"}:
            return False
    return True


def _process_group_is_alive(pgid: int) -> bool:
    """Check group liveness; a Linux group containing only zombies is dead."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False

    if sys.platform == "linux":
        proc_dir = Path("/proc")
        if not (proc_dir / "self" / "stat").is_file():
            return True
        try:
            entries = list(proc_dir.iterdir())
        except OSError:
            return True
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                stat = _parse_proc_stat((entry / "stat").read_text(encoding="utf-8"))
            except FileNotFoundError:
                continue
            except OSError:
                return True
            if stat is None:
                return True
            if stat[2] == pgid and stat[0] not in {"Z", "X"}:
                return True
        return False
    return True


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Kill the worker and ALL descendants — including separate-session Chrome groups — then reap."""
    if os.name != "posix":
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover - unkillable child
            pass
        return

    worker_pid = proc.pid
    my_pgid = os.getpgrp()

    # Pause the worker briefly so it cannot fork new children while we snapshot its tree.
    if worker_pid != my_pgid:
        _signal_pgid(worker_pid, signal.SIGSTOP)

    # Enumerate descendants BEFORE killing the worker (killing the worker first would
    # reparent Chrome — which Choreographer starts with start_new_session=True — to PID 1).
    descendants = _collect_descendant_pids(worker_pid)
    target_pgids: set[int] = set()
    if worker_pid > 0 and worker_pid != my_pgid:
        target_pgids.add(worker_pid)
    for dpid in descendants:
        try:
            pg = os.getpgid(dpid)
        except (ProcessLookupError, PermissionError, OSError):
            continue
        if pg > 0 and pg != my_pgid:
            target_pgids.add(pg)

    # Kill descendant process groups and PIDs first, then the worker process group.
    for pg in target_pgids:
        if pg != worker_pid:
            _signal_pgid(pg, signal.SIGKILL)
    for dpid in descendants:
        _signal_pid(dpid, signal.SIGKILL)
    if worker_pid != my_pgid:
        _signal_pgid(worker_pid, signal.SIGKILL)
    try:
        proc.kill()
    except OSError:
        pass

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover - unkillable child
        pass

    # Wait briefly until no killed process is alive. Without an init process, Linux
    # can retain reparented grandchildren as zombies, which still answer kill(..., 0).
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        still_present = False
        for pg in list(target_pgids):
            if not _process_group_is_alive(pg):
                target_pgids.discard(pg)
                continue
            _signal_pgid(pg, signal.SIGKILL)
            still_present = True

        for dpid in list(descendants):
            if not _pid_is_alive(dpid):
                descendants.remove(dpid)
                continue
            _signal_pid(dpid, signal.SIGKILL)
            still_present = True

        if not still_present:
            break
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
        logger.warning("Chart render worker timed out after %ss; killing process tree %s", total_timeout_s, proc.pid)
        _kill_process_tree(proc)
    except Exception as exc:
        error_msg = f"chart worker failed: {exc}"
        logger.warning("Chart render worker failed unexpectedly: %s", exc)
        _kill_process_tree(proc)
    finally:
        if proc.poll() is None:
            _kill_process_tree(proc)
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
