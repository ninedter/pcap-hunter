### Phase 5 — package "SVG charts; drop kaleido and Chrome from the image" (STRAT-8)

PDF charts are currently rendered to raster images by kaleido/Chrome in a separate worker process, which is the
single biggest dependency in the runtime image and the source of the chart-worker timeouts in CI.

1. Render charts as SVG embedded directly in the PDF HTML instead of PNG images produced out of process. Keep the
   visual result recognisably the same (same series, colours, labels, legends, axis formatting) and keep the existing
   accessible text alternatives.
2. Delete the chart worker machinery once nothing uses it: `app/reports/chart_render_worker.py`, the worker spawn /
   process-tree kill / zombie-reaping code, and `app/reports/chart_images.py` raster paths. Remove `kaleido` (and the
   Chrome/Chromium install) from `Dockerfile`, `requirements-runtime.txt` and the locks (`make lock`), and update
   `docker/verify_runtime.py` to reject Chrome/kaleido in the runtime image.
3. Tests: `tests/test_chart_rendering.py` and `tests/test_pdf_integration.py` must pass without any subprocess; add a
   test that the generated PDF HTML contains `<svg` for each expected chart and no `data:image/png` chart payloads;
   keep a test asserting non-finite and empty-series data still render safely.
4. Report the image size reduction and the PDF-suite wall-time change.

**You own:** `app/reports/charts.py`, `app/reports/chart_images.py`, `app/reports/chart_render_worker.py` (deletion),
`app/reports/pdf_generator.py` chart embedding, `Dockerfile`, `requirements-runtime.txt` + locks,
`docker/verify_runtime.py`, the chart tests. **Do not edit:** detector logic, API routes, frontend charts (the React
app has its own charts — out of scope).

Acceptance: full pytest with no chart subprocess, ruff, `make lock-check`, and the orchestrator's Docker gate showing
no Chrome/kaleido in the runtime image (give exact commands in your report).
