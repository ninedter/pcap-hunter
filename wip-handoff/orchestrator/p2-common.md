
## Phase 2 — read this first
Your package is defined in `docs/reviews/2026-11-30-phase2-design.md`: read the WHOLE document, then implement your
package row in §3 ("Work packages and merge plan") following §2's signatures/compatibility rules and §4's risks. Your
file ownership is exactly that row's "May edit / must not edit" list (plus the tests it names). Other Phase 2 packages
run concurrently in sibling worktrees: P2-A contracts+stores, P2-B settings+paths, P2-C finalization+job execution,
P2-D UI wire contract. Merge order is A → B → C → D.

The design was written BEFORE Phases 0 and 1 landed. Re-verify every reference against the current code and build on
what now exists instead of re-creating it:
- Phase 0: `Analysis.correlations` / `attack_timeline` already persist (columns `correlations_json`,
  `attack_timeline_json`; `app/analysis/narrator.py::build_saved_findings`); strict non-finite-scrubbing blob encoder;
  `app/api/queue.py::_mp_context()` (forkserver on Linux, spawn elsewhere) already used for both pool constructions;
  `ConfigManager.load_saved()/explicit_keys()` + `_explicit_keys` record (explicit user value > env > default);
  `app/pipeline/osint.py::redact_secrets`; `tests/test_layering.py` with a shrinking `ALLOWLIST` — remove entries as
  your package removes the edges (the test fails on stale entries); TLS/carve timeout warnings; per-PDF isolated chart
  worker `app/reports/chart_render_worker.py`; `tests/corpus/` known-answer ratchet; `scripts/bench_pipeline.py`
  detection digest.
- Phase 1: egress policy (`app/security/egress.py`, `cfg_egress_policy`, receipts in `capture_metrics`), parser env
  scrub + rlimits (`app/security/parser_exec.py`, `rlimit_exec.py`), streaming uploads
  (`app/api/upload_stream.py`), job deadline, carve caps/dedup + wrapped carved files (`read_carved()`), retention TTLs
  + GC, SEC-3 migration of stored secrets, SEC-5 PDF narrative escaping, optional UI launch token. Preserve all of it
  and keep its tests green.
Keep re-export/wrapper shims for every test patch target listed in design §4.3 until tests move deliberately.
Use the design's acceptance evidence as your test plan. When your package is complete and green, also run
`PYTHONPATH=. <venv python> scripts/bench_pipeline.py --size 10MB --runs 1 --compare docs/benchmarks/2026-11-30-host-baseline.json`
(or the closest supported flags — read its --help) and report whether the detection digest is unchanged.
