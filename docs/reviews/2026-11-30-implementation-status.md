# Roadmap implementation status (2026-11-30)

Tracks implementation of [`2026-11-30-multi-model-review.md`](2026-11-30-multi-model-review.md) (phases 0–5) on the
integration branch `claude/review-roadmap`. Phase 2 follows the package design in
[`2026-11-30-phase2-design.md`](2026-11-30-phase2-design.md).

## How the work was run

- Each package was implemented by one agent in its own git worktree (`pcap-hunter-wt/<package>`, branch
  `wt/<package>`), then independently reviewed by a different agent instance, fixed, rechecked, and merged with
  `--no-ff` into `claude/review-roadmap`.
- Gate after every merge: `make verify` on the host; the canonical Docker gate (`docker build --target test` +
  `docker run --rm --init …`) was run after Phase 0 and again after Phase 1 isolation, hygiene and egress had merged
  (2119 passed in the image).
- Nothing has been pushed; `main` is untouched.

## Done (merged into `claude/review-roadmap`)

| Phase | Items | Notes |
|---|---|---|
| 0 | B1–B17, strict blob encoder, layering guard, coverage floor (66%), `.DEFAULT_GOAL := help` | B15 ended as a per-PDF chart worker process killed by process tree; B5 Zeek pruning was re-enabled by P2-C once JA3 evidence persisted |
| 1 | SEC-1A (parser env allowlist + rlimit launcher, separate config-key volume), SEC-6, SEC-2 egress policy (offline default, intel-only, full; no-redirect/no-proxy LLM clients; `tshark -n`, `ZEEK_DNS_FAKE=1`; upgrade notice), rDNS bounds, defanging, SEC-3 migration + write-side redaction, SEC-4 optional launch token, SEC-5 escaping, REL-1 streaming uploads, REL-2 job deadlines + carve caps/dedup/wrapped carved files + YARA budget, REL-3 retention TTLs | |
| 2 | Packages A (contracts, versioned blobs, migrations on `PRAGMA user_version`, store split, `connect_sqlite`), B (`RunSettings.resolve`, `run_profile`, one `DataPaths` root), C (single `finalize_analysis`, persisted JA3 evidence, `JobKind`), D (Pydantic UI response models, OpenAPI snapshot, generated `.d.ts`, `typecheck:ui`) | P2-C review follow-ups in progress (see below) |
| 3 (prep) | Bilingual v3 workbench manuals; GHCR multi-arch release workflow with SBOM/provenance and serialized alias promotion | |
| 4 (prep) | Known-answer detection corpus + ratchet (`tests/corpus/`) | |
| 5 (prep) | Seeded benchmark harness + detection digest (`scripts/bench_pipeline.py`, host baseline in `docs/benchmarks/`) | |

Latest host gate on the integration head: 2291 passed, 4 skipped, coverage 73.6%.

## In progress (branches with work-in-progress commits and a handoff in each worktree's `.agent-report.md`)

| Branch | Scope | State |
|---|---|---|
| `wt/p2-c` | P2-C review fixes: trusted egress ceiling at execution, central LLM snapshot at enqueue, JA3 parse-failure coverage, four-writer parity test | fixing |
| `wt/p4-detectors` | notice/files/http detectors, correlation signals, IOCScorer removal, corpus tuning — REWORK after review (Zeek file hashing policy, Basic-auth password scrubbing, exfil wiring, notice roles, HTTP signal grouping, perf) | rework |
| `wt/p3-packaging` | Streamlit as optional extra, charts/colors → `app/reports`, `pyproject [project]` + CLI, single version source | started |
| `wt/p3-frontend` | `App.jsx` feature split, lazy loading, a11y, stale copy | started |
| `wt/p3-fetests` | Vitest + Testing Library flows, Playwright + axe smokes, CI | started |
| `wt/p3-docs` | OpenAPI-generated API reference, manuals/README/CHANGELOG updates, link checker | started |
| `wt/p4-registry` | `Finding` contract, detector registry, detection profiles (YAML), suppressions with audit, JA3/JA3S pair wiring | started |
| `wt/p4-lineage` | Zeek uids + frame ranges, `EvidenceRef`, copy-ready filters, bounded supporting-PCAP export | started |
| `wt/p4-llm` | schema-validated, evidence-cited LLM claims | started (WIP) |

## Not started

- Phase 3: rename `prototype-friendly-ui/` → `web/` (after the frontend split; keep the Sites hand-off), staged Ruff
  expansion (UP, B, SIM, S110, B904, B905, RUF013, PERF401) and mypy on `app/pipeline` + `app/api` — run last to avoid
  conflicts.
- Phase 5: `StageTimer` persisted under `capture_metrics["perf"]`; SEC-1B (all uploads parsed in the network-none job
  container); one worker pool owned by a jobs service; fused TLS + carve TShark pass behind the detection-digest parity
  gate; bootstrap memoisation/precompute + `GZipMiddleware`, `executemany` evidence snapshot outside the write
  transaction, keyset IOC-feed paging; SVG charts to drop kaleido + Chrome from the image; CI fast/slow split.

## Known follow-ups

- README/manual wording updates listed in the `wt/p3-docs` brief (retention TTLs, install-prebuilt link, Linux
  `./data` ownership for uid 1000, stale v3 wording).
- `ci.yml`: run `tests/test_release_workflow.py` in the quick job; factor acceptance steps shared with `release.yml`.
- The shared-Windows-JA3 + C2-JA3S corroboration (B6) only fires once JA3/JA3S pairs reach
  `features.artifacts.ja3` (assigned to `wt/p4-registry`).
- Parser child-process egress is controlled by `tshark -n` and `ZEEK_DNS_FAKE=1`; the hard network boundary for
  ordinary uploads arrives with SEC-1B.
