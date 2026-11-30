### Phase 5 — package "StageTimer instrumentation" (PERF §4)

Everything else in Phase 5 is a performance change that must be measured; this package provides the measurement.

1. Add a `StageTimer` (suggested home: `app/pipeline/perf.py`, a small context manager + collector) that records per
   pipeline stage: wall time, child-process CPU time (user+sys, via `resource.getrusage(RUSAGE_CHILDREN)` deltas —
   note the macOS vs Linux max-RSS unit difference: bytes on macOS, KiB on Linux; normalise to bytes and test both),
   peak RSS, bytes read/written where known, and a `partial` flag when a stage was truncated by a deadline or a cap.
2. Wire it through `app/pipeline/runner.py` around every stage, and persist the collected map under
   `capture_metrics["perf"]` on the analysis. It must go through the Phase 2 contracts/blob path with a
   `schema_version` and upgrade-on-read, and must NOT change the detection digest — add a test proving
   `detection_digest` is identical with and without the perf block.
3. Make `scripts/bench_pipeline.py` read and report the persisted per-stage numbers (table + JSON), so later Phase 5
   packages can attribute a regression to a stage.
4. Timing must be cheap and must never fail a run: a timer error is logged and dropped, never raised.

**You own:** `app/pipeline/perf.py` (new), the stage wiring in `app/pipeline/runner.py`, the `capture_metrics`
contract addition in `app/contracts/`, `scripts/bench_pipeline.py`, tests. **Do not edit:** detector logic, the
digest computation itself, API routes, frontend.

Acceptance: full pytest, ruff, and `scripts/bench_pipeline.py --size 10MB --compare <host baseline>` with an
unchanged detection digest and no more than a few percent wall-time overhead (report the measured overhead).
