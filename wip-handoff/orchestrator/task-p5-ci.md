### Phase 5 — package "CI fast/slow split" (DX-2)

PR feedback is currently about 8 minutes warm and about 53 minutes cold. Target: under about 10 minutes warm for the
required signal, with the slow work still running but not blocking.

1. Restructure `.github/workflows/ci.yml` into a required fast path (lint, `make lock-check`, the OpenAPI/contract
   drift tests, `npm run typecheck:ui`, `npm run test:unit`, and the fast Python subset) and a non-required slow path
   (the full Docker image build + in-image suite, Playwright, the corpus ratchet, the benchmark). Nothing may be
   silently dropped — every job that exists today must still run somewhere.
2. Mark the fast jobs as the required checks and keep the slow ones reported but non-blocking. Do not rename the
   existing `test` job (other config references it) and do not add the slow jobs to `test.needs`.
3. Improve cold-build time with proper layer and dependency caching for the Zeek/TShark build stage, keyed so a stale
   cache can never silently serve a wrong binary.
4. Keep the current hardening: `permissions: contents: read`, SHA-pinned actions, `persist-credentials: false`.
   Also fold in the known follow-up: run `tests/test_release_workflow.py` in the quick job, and factor the acceptance
   steps shared between `ci.yml` and `release.yml` instead of duplicating them.
5. Because this cannot be verified by running CI from here, add `tests/test_ci_workflow.py` assertions for the
   structure you rely on (job names, required/non-required split, no job orphaned, the hardening settings present)
   so a future edit that breaks the split fails locally.

**You own:** `.github/workflows/ci.yml`, `.github/workflows/release.yml` (shared-step factoring only),
`tests/test_ci_workflow.py` (new), `tests/test_release_workflow.py`. **Do not edit:** application code, the Dockerfile
(the SVG-charts package owns it), detector logic.

Acceptance: full pytest, ruff, and a written mapping in your report of every job today → where it runs after the
split, with the expected warm/cold timings.
