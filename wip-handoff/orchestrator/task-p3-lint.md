### Phase 3 finisher — package "staged ruff expansion + mypy" (QUAL)

Run this LAST in Phase 3; it touches many files and conflicts with everything still in flight.

1. Expand the Ruff rule set in `pyproject.toml` by one stage: add `UP, B, SIM, S110, B904, B905, RUF013, PERF401`.
   Fix every finding (about 200 low-churn changes expected). Rules to follow while fixing:
   - `B904`: `raise ... from err` (or `from None` where the cause is deliberately dropped) — never swallow the cause
     silently.
   - `S110` (`try/except/pass`): do not add a bare `# noqa`; either log at debug with context or narrow the except.
   - `UP`/`SIM`/`PERF401` changes must be behaviour-preserving; if a rewrite changes semantics (generator vs list,
     short-circuit order), keep the original and add a targeted `noqa` with a one-line reason comment.
   Do NOT add `BLE` or `TRY` in this package.
2. Add mypy to `app/pipeline` and `app/api` only (mypy is already on the host venv). Configure it in `pyproject.toml`
   with a pragmatic strictness: `check_untyped_defs`, `warn_redundant_casts`, `warn_unused_ignores`, and
   `disallow_untyped_defs` only for new modules under `app/contracts` and `app/services` if that is already clean.
   Add per-module `ignore_errors` entries ONLY where the alternative is a large unrelated refactor, each with a
   comment naming the follow-up.
3. Wire both into the fast `quick` CI job and into `make lint` / `make verify`.

**You own:** `pyproject.toml` lint/mypy config, the mechanical fixes across `app/`, `scripts/` and `tests/`,
`.github/workflows/ci.yml` quick job, `Makefile` lint targets. **Do not edit:** test expectations, detector thresholds,
contract schema versions, or any behaviour. A test that starts failing means the rewrite changed behaviour — revert
that rewrite.

Acceptance: `ruff format --check .`, `ruff check .`, `mypy app/pipeline app/api`, full pytest unchanged
(same pass count), and `scripts/bench_pipeline.py --compare` detection digest unchanged.
