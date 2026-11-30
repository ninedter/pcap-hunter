### Phase 5 — package "fused TLS + carve TShark pass" (PERF-2)

The pipeline currently makes several separate TShark passes over the same capture. Fuse them behind a strict parity
gate.

1. Combine the TLS-certificate pass (`app/pipeline/tls_certs.py`) and the carve pass (`app/pipeline/carve.py`) into a
   single TShark invocation where the capture is read once, keeping both outputs byte-for-byte equivalent to today.
   Keep the Phase 1 launcher (env scrub, rlimits, `-n`), the REL-2 caps (carve size/count/dedup, wrapped carved
   files) and the deadline/partial behaviour.
2. Prefer Zeek-first TLS: when the Zeek `ssl.log` and `x509.log` already carry what the TLS stage needs, use them and
   run the deep TShark certificate extraction only on demand (a finding needs a field Zeek did not record). Make the
   trigger explicit and testable, not a heuristic buried in a branch.
3. PARITY GATE — non-negotiable: `scripts/bench_pipeline.py --compare docs/benchmarks/<host baseline>` must produce an
   identical detection digest, and you must add a test that runs both the old and the new path over a fixture capture
   and asserts the TLS alert records and the carved-file manifest are equal. If a difference is genuinely an
   improvement, stop and report it to the orchestrator rather than updating the baseline yourself.
4. Report the measured wall-time and child-CPU change per stage using the persisted `capture_metrics["perf"]` block
   from the StageTimer package (merge that package first if it has landed).

**You own:** `app/pipeline/tls_certs.py`, `app/pipeline/carve.py`, the stage wiring in `app/pipeline/runner.py` for
those two stages, tests. **Do not edit:** Zeek invocation policy owned by the detectors package (coordinate),
detector thresholds, the digest computation.

Acceptance: full pytest, ruff, identical detection digest, parity test green, and a reported speed-up.
