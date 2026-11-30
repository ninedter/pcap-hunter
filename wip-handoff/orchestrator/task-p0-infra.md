### Phase 0 — package D "build, CI, dependency and docs hygiene": B5, B9, B13, B17, layering guard, coverage floor, default goal

Read rows B5, B9, B13 and B17 of the Phase 0 table and the Phase 0 "Additions" bullets in the plan.

1. **B5 — README promises 7-day pruning, compose disables it.** `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` in
   `docker-compose.yml` turns off BOTH the API GC (`app/api/app.py`) and per-run dir pruning
   (`app/pipeline/runner.py`, near the top: `RUN_DIR_RETENTION_SECONDS`). Decouple them: the flag should preserve
   saved cases/captures (its purpose) but scratch per-run work dirs (`data/zeek/<run>/`, `data/carved/<run>/`) are
   still pruned after `RUN_DIR_RETENTION_SECONDS` (they are re-creatable working output; saved evidence lives in
   SQLite). If the code shows a carved dir is referenced by a saved analysis in a way that pruning would break,
   don't prune it; report instead. Then make README (EN `README.md` and `docs/zh-TW/README.md`, Traditional
   Chinese with Taiwan wording) describe exactly what is pruned and what is preserved, including that carved
   files (potential malware) accumulate in `./data/carved` until pruned. Tests for the decoupled behaviour.
2. **B9 — upload limits can't work in Docker.** Client allows 1 GiB/file and 5 GiB/batch
   (`prototype-friendly-ui/src/uploads.js`), the server allows 2 GiB (`get_settings().max_pcap_bytes`,
   `app/web/app.py`), but `/tmp` is a 1 GiB tmpfs in compose that Starlette spools the multipart body into before
   the size check. Phase 0 scope: (a) point `TMPDIR` for the web and API services at a disk-backed directory on the
   data volume (create it at startup if missing, owned by the runtime user; check the Dockerfile's user/paths;
   don't edit early Dockerfile build stages); (b) make the client limits match the server: expose the server's
   per-file/per-batch/file-count limits in the existing bootstrap/settings payload and have `uploads.js` use them,
   keeping the current constants only as a fallback; update `prototype-friendly-ui/tests/*` accordingly.
   Streaming upload writes and early `Content-Length` rejection are Phase 1 — don't do them now.
3. **B13 — CI gaps.** In `.github/workflows/ci.yml` (keep actions pinned by SHA, `permissions: contents: read`,
   `persist-credentials: false`; don't rename the `test` job):
   - run `make lock-check` in the `quick` job (install uv at the version pinned in `requirements-build.lock` /
     wherever the repo pins it, using hash-checked install; read the Makefile `lock`/`lock-check` targets first).
   - add a coverage floor: measure current coverage on the host (`PYTHONPATH=. $ROOT/.venv/bin/python -m pytest
     tests/ -q --cov=app --cov-report=term | tail`), set `--cov-fail-under` a few points below the measured value,
     and apply it where the suite runs in CI and in `make docker-verify` (record the measured number in your report;
     the orchestrator re-measures in Docker).
   - `Makefile`: `.DEFAULT_GOAL := help` (make sure a `help` target exists and lists targets), so bare `make` no
     longer runs `install`.
4. **B17 — eight runtime dependencies are never imported by `app/`.** Candidates: matplotlib, pyshark, scapy,
   ujson, tqdm, PyYAML, python-dateutil, brotli (check exact names in `requirements-runtime.txt`). For each, grep
   `app/`, `scripts/`, `docker/`, `tests/`, the Dockerfile and `pyproject.toml`; check comments in the requirements
   files for deliberate security floors on transitive deps (e.g. brotli/dateutil may be pinned on purpose because
   another package pulls them; if so keep them, documented). Remove truly unused runtime deps; move test-only ones
   (e.g. scapy for fixture generators) to `requirements-dev.txt`. Regenerate locks with `make lock` (uv is at
   `/Users/ninedter/.local/bin/uv`; network access is available) and confirm `make lock-check` passes. Re-run the
   full suite afterwards. Note in your report every package that left `requirements.lock`.
5. **Layering guard.** Add `tests/test_layering.py`: build the import graph of `app/` with `ast` (absolute and
   relative imports, including function-level imports) and assert the target-architecture rules from the plan's
   "Target architecture" section: nothing imports an adapter (`app.web`, `app.api`, `app.agents.routes`,
   `app.agents.mcp`, `app.ui`, `app.main`) except other adapters/entry points; `app.database` never imports
   `app.agents`; `app.reports` never imports `app.ui`. Record every current violation in an explicit
   `ALLOWLIST` (module → imported module, with a one-line reason) so the test passes today; make the test also fail
   when an allowlist entry is no longer needed (shrinking allowlist).

**You own:** `docker-compose.yml`, `README.md`, `docs/zh-TW/README.md`, `.github/workflows/ci.yml`, `Makefile`,
`pyproject.toml`, `requirements-*.txt`, `requirements*.lock`, `prototype-friendly-ui/src/uploads.js` and the
upload-limit part of `app/web/app.py` / bootstrap payload, `app/api/app.py` (GC flag only), the run-dir pruning
function in `app/pipeline/runner.py`, `tests/test_layering.py`, and tests for these.
**Do not edit:** `app/agents/*`, `app/database/*`, `app/api/routers/*`, `app/api/queue.py`, `app/api/settings.py`,
`app/reports/*`, `app/pipeline/` files other than the pruning function in `runner.py`, `app/web/state.py`
(except adding the upload limits to the bootstrap payload if that is where it is built — keep it to a few lines),
the `Dockerfile` early (Zeek/TShark) stages.
