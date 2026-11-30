### Phase 1 — package C "uploads & job budgets": REL-1/B9 (remainder), REL-2 (minus rDNS), carved-file wrapping

Read REL-1 (Phase 1 bullet), REL-2, REL-3 in the plan. Phase 0 already moved `TMPDIR` to disk and made the client
use server-served limits — check what landed (`git log --oneline -30`) before you start.

1. **Uploads (REL-1).** Acceptance from the plan: *a 1.5 GB upload either succeeds or is rejected before transfer.*
   - Reject early on `Content-Length` (before reading the body) when it exceeds the per-request/batch limit, in
     both the workbench upload route (`app/web/app.py::upload_pcaps`) and the Integrations API upload
     (`app/api/routers/pcaps.py`), returning a clear 413 JSON error the SPA already knows how to show (check
     `prototype-friendly-ui/src/uploads.js` / `workbench.js`).
   - Stream multipart bodies straight to their destination files with running size accounting, aborting as soon as
     a per-file or total limit is exceeded and deleting partial files (use `python_multipart`'s streaming parser,
     already a dependency; no new deps). Don't spool the whole body via `await request.form()` first.
   - Tests: oversized Content-Length rejected without reading the body (use a stream that fails if read); chunked
     body without Content-Length exceeding the limit aborts mid-stream and leaves no partial file; a normal
     multi-file upload still works end to end (existing tests stay green). Keep pcap/pcapng magic validation.
2. **Job deadline → partial result (REL-2).** Add a per-job wall-clock budget (`JOB_DEADLINE_SECONDS` in
   `app/config.py`, env override). Stages check a shared deadline object (pass it through `PipelineOptions` /
   the runner's progress adapter and the worker's manual stages in `app/api/queue.py`); when it expires, remaining
   optional stages (carve, YARA, OSINT, LLM) are skipped, a `WARNING_JOB_DEADLINE` warning is recorded, and the job
   completes with the partial result instead of failing. The existing per-subprocess timeouts stay.
3. **Carve caps + dedup (REL-2).** `app/pipeline/carve.py`: max carved files per run, max bytes per file and per
   run (named constants in `app/config.py`), sha256 dedup (same content stored once; each occurrence still
   recorded with its flow `src_ip`/`dst_ip`), and a warning when a cap truncates. YARA (`app/pipeline/yara_scan.py`):
   keep 60 s per file but add a total scan budget per run and skip-with-warning when exceeded.
4. **Carved files stored wrapped (REL-3 part).** Carved payloads may be live malware. Store them wrapped so they
   can't be executed or auto-opened by accident: e.g. a small header + gzip with a `.carved.gz` suffix and 0o400
   permissions (stdlib only), or another stdlib-only scheme; the sha256 is always of the ORIGINAL bytes. YARA must
   scan the unwrapped bytes in memory (`rules.match(data=...)`). Find every reader of carved files (download
   endpoints, PDF, exports, agents) and make them unwrap via one helper (`app/pipeline/carve.py::read_carved()`).
   Old unwrapped files from earlier versions must still be readable.

**You own:** upload handling in `app/web/app.py` and `app/api/routers/pcaps.py`, `app/pipeline/carve.py`,
`app/pipeline/yara_scan.py`, the deadline plumbing in `app/pipeline/runner.py` / `app/pipeline/progress.py`, the
deadline checks around stages in `app/api/queue.py` (not the OSINT/rDNS or LLM stage bodies), readers of carved files,
`app/config.py` (new constants), `prototype-friendly-ui/src/uploads.js` (413 handling only), and tests.
**Do not edit:** subprocess launch lines in `app/pipeline/*` (another agent wraps them — if your carve change touches
the `subprocess.Popen` line, keep the call shape and leave the `env`/argv to them), `app/pipeline/osint.py`,
`app/security/*`, the OSINT/rDNS + LLM stages of `app/api/queue.py`, `app/web/state.py`, `app/api/gc.py`,
`app/reports/*`, `docker-compose.yml`, `app/utils/config_manager.py`, React files other than `uploads.js`.
