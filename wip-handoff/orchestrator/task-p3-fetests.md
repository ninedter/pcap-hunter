### Phase 3 — package "frontend test tooling": Vitest + Testing Library + Playwright/axe smokes

1. Add Vitest + @testing-library/react + jsdom (devDependencies, exact versions ≥ 2 weeks old, `npm install` updates
   `package-lock.json`; keep `npm ci` reproducible and `npm audit --omit=dev` clean) and write component tests for 5 core
   flows: upload validation + limits, run setup (egress policy, skipped stages), findings/verdict rendering, evidence
   table pagination/export, settings save (incl. error contract). Use the existing API contract types/fixtures; mock fetch
   at the boundary.
2. Add 3–4 Playwright smoke tests with `@axe-core/playwright` that run against the FastAPI-served production build
   (`make web-build` then `uvicorn app.web.app:create_app --factory` on a free port with a temp data dir, offline policy):
   bootstrap loads, upload of `tests/fixtures/tiny.pcap` reaches a completed analysis, findings/evidence screens render,
   no serious/critical axe violations (or a documented allowlist). Install browsers via `npx playwright install chromium`.
3. npm scripts: `test:unit` (vitest), `test:e2e` (playwright), keep `test:ui` (node --test) unchanged.
4. CI: add the vitest run to the `quick` job; add a separate non-required job (or the quick job if fast enough) for
   Playwright that builds the web bundle, installs Python deps from the hash-locked test lock, starts the server, runs the
   smokes, uploads the report on failure. Keep every action SHA-pinned, `permissions: contents: read`,
   `persist-credentials: false`; don't rename the `test` job.
NOTE: another agent is concurrently splitting `App.jsx` into feature folders — write tests against stable user-visible
behaviour (roles/labels/text), not file paths, and merge `claude/review-roadmap` before your final gate.
**You own:** `prototype-friendly-ui/package.json`, `package-lock.json`, `vitest.config.*`, `playwright.config.*`,
`prototype-friendly-ui/tests-unit/**`, `prototype-friendly-ui/e2e/**`, `.github/workflows/ci.yml` (new steps/jobs only),
a helper script under `scripts/` to boot the server for e2e. **Do not edit:** `prototype-friendly-ui/src/**` (except
adding `data-testid`s if unavoidable — report them), Python app code.
