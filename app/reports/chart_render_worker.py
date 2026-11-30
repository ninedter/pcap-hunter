"""Isolated child worker that renders a PDF's Plotly charts in one Kaleido browser.

Invoked by ``app.reports.chart_images`` as an isolated subprocess
(``python -I .../chart_render_worker.py``) in its own process group. Reads one
JSON payload from stdin, renders every chart through a single public
``kaleido.Kaleido(n=1)`` async context manager, and flushes one JSON line per
chart to stdout.
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
from typing import Any


def _emit(record: dict[str, Any]) -> None:
    """Write one newline-terminated JSON record and flush immediately."""
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
    sys.stdout.flush()


async def _render_all(payload: dict[str, Any]) -> int:
    """Render every chart in ``payload`` with one ``kaleido.Kaleido(n=1)`` instance."""
    import kaleido

    charts = payload.get("charts") or []
    if not charts:
        return 0

    kaleido_kwargs = dict(payload.get("kaleido_kwargs") or {})
    kaleido_kwargs["n"] = 1
    topojson = payload.get("topojson")

    async with kaleido.Kaleido(**kaleido_kwargs) as renderer:
        for item in charts:
            idx = int(item["index"])
            fig = item["fig"]
            opts = item.get("opts") or {"format": "png"}
            try:
                png_bytes = await renderer.calc_fig(fig, opts=opts, topojson=topojson)
            except Exception as exc:  # noqa: BLE001
                _emit({"index": idx, "error": str(exc)})
                return 1
            _emit({"index": idx, "png_b64": base64.b64encode(png_bytes).decode("ascii")})
    return 0


def main() -> int:
    """CLI entrypoint: read JSON request on stdin, stream JSONL results on stdout."""
    raw = sys.stdin.read()
    if not raw.strip():
        return 0
    payload = json.loads(raw)
    return asyncio.run(_render_all(payload))


if __name__ == "__main__":
    raise SystemExit(main())
