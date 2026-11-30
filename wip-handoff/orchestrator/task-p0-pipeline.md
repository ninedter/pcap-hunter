### Phase 0 — package C "pipeline robustness & workers": B7, B8, B14, B15, B16

Read rows B7, B8, B14, B15 and B16 of the Phase 0 table in the plan.

1. **B7 — silent timeouts.** In `app/pipeline/tls_certs.py` a TLS extraction timeout returns `[]` with no
   pipeline warning. In `app/pipeline/carve.py` a carve timeout drops results whose files were already written.
   - TLS: surface the timeout as a pipeline warning code (follow how `pyshark_timeout` / the `WARNING_*` codes
     work in `app/pipeline/runner.py` and how they reach `PipelineResult.warnings`), keeping any partial
     certificates that were parsed before the timeout if the code structure allows it.
   - Carve: on timeout, keep and hash the files that were already written (same record shape as a normal run,
     including `src_ip`/`dst_ip`), and emit a carve-timeout warning.
   - Tests: simulate `subprocess.TimeoutExpired` (with the real exception type and its `output`/`stdout`
     attributes) and assert the warning code plus the retained results.
2. **B14 — carve hex validation is per character in Python.** `app/pipeline/carve.py` validates hex text
   character by character before `bytes.fromhex`, which already validates (about 90× slower; ~6 s GIL-held per
   100 MB). Replace it with `bytes.fromhex` (+ `ValueError` handling) while keeping exactly the current semantics
   for separators/whitespace/odd length/invalid input (write characterisation tests on the current behaviour
   FIRST, using verbatim tshark hex output shapes, then switch the implementation).
3. **B15 — one headless Chrome launch per PDF chart.** `app/reports/chart_images.py` renders each chart with
   kaleido separately (up to 8 Chrome launches per PDF). The installed kaleido is **1.5.0** — check its real API
   in `$ROOT/.venv/lib/python3.13/site-packages/kaleido/` (e.g. `start_sync_server`/`stop_sync_server`, or a
   batch `write_fig_sync`/`calc_fig_sync` over many figures). Render all charts of one PDF through one browser
   session, with a safe fallback to the current per-figure path if the server cannot start, and make sure the
   server is stopped even on exceptions. Keep `tests/test_chart_images.py` / `tests/test_chart_rendering.py`
   passing; add a test that asserts one server start for N charts (mock kaleido's server entry points; also keep at
   least one real kaleido render test working on this host if Chrome is available, skip cleanly otherwise).
4. **B16 — no explicit multiprocessing start method.** `ProcessPoolExecutor(max_workers=...)` in
   `app/api/queue.py` (the queue class near the bottom of the file) forks from a multi-threaded uvicorn process.
   Pass an explicit `mp_context`: `forkserver` on Linux, `spawn` elsewhere (macOS default), via one small helper
   (e.g. `app/api/queue.py::_mp_context()` or `app/utils/`). Check that the worker entry function and its
   arguments are importable/picklable under spawn/forkserver (no reliance on state inherited by fork such as
   module globals set at runtime, monkeypatches, open SQLite connections). Search the whole repo for other
   `ProcessPoolExecutor` / `multiprocessing` uses (`app/web/`, `app/agents/`, `app/pipeline/batch.py`) and apply
   the same helper. Tests: the helper returns the right context per platform; the executor is constructed with it.
   Note `tests/test_config_manager_fork.py` currently emits a fork DeprecationWarning — leave that test's intent
   intact.
5. **B8 — worker count ignores the container limit.** `app/api/settings.py` uses `os.cpu_count() // 2` workers
   while the container is limited to `cpus: 2, mem_limit: 4g` (see `docker-compose.yml`). Compute the default from
   the effective CPU quota (cgroup v2 `/sys/fs/cgroup/cpu.max`, falling back to `os.process_cpu_count()` /
   `os.sched_getaffinity` / `os.cpu_count()`) AND cap it by memory (cgroup `memory.max`; assume a documented
   per-worker budget, e.g. 1.5 GiB, as a named constant in `app/config.py`), minimum 1. The explicit
   `PCAP_HUNTER_API_WORKERS` env var still wins. Find the web app's worker-count setting too (the web workbench has
   its own pool) and use the same helper. Tests: fake cgroup files in tmp dirs (`max 100000`, `200000 100000`,
   `max` memory, numeric memory) → expected counts.

**You own:** `app/pipeline/tls_certs.py`, `app/pipeline/carve.py`, `app/pipeline/runner.py` (warning codes only),
`app/reports/chart_images.py`, `app/api/settings.py`, the process-pool / executor section of `app/api/queue.py`,
worker-count settings in `app/web/`, `app/config.py` (new constants only), and tests for these.
**Do not edit:** `app/agents/spool.py`, `app/database/*`, `app/api/routers/*`, `app/reports/pdf_generator.py`,
`app/pipeline/osint.py`, `app/pipeline/ja3.py`, the persistence and LLM-settings sections of `app/api/queue.py`,
`app/web/state.py`, `docker-compose.yml`, `Makefile`, CI, requirements files, README.
