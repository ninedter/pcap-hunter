# Roadmap implementation status (2026-11-30)

> This document records the project at the revision reviewed. For current installation, clone the repository and run `make docker-up` as shown in the [quick start](../../README.md#quick-start).

Phases 0–5 from the [multi-model review](2026-11-30-multi-model-review.md) are
integrated on `claude/review-roadmap`. The [Phase 2 design](2026-11-30-phase2-design.md)
and [earlier research](2026-10-03-improvement-research.md) give the original scope.
The commit IDs below refer to the integration branch's first-parent history.
**Done** means the change is merged. **Done with limits** means a scoped version
is merged. **Deferred** means there is no implementation for that proposal in
this integration. The tables record source status. Image builds, native acceptance
and release publication are tracked separately.

## Phase 0 bugs and hygiene

| Item | Status | Integration commits | Result |
| --- | --- | --- | --- |
| B1 | Done | `31562a6`, `6eb9c35` | Agent analysis saves beacon records in the shape used by workbench and PDF. |
| B2 | Done | `31562a6`, `6eb9c35` | Save correlations and attack timeline and share persisted report inputs. Older analyses can have unknown evidence fields. |
| B3 / SEC-3 | Done | `b9c00f4`, `a0bbadb` | Redact provider errors on write and migrate previously stored OSINT data. |
| B4 | Done with limits | `31562a6` | Case deletion attempts cleanup of numbered uploads and associated output after deleting the database rows. File removal is best effort and leaves externally supplied paths alone. |
| B5 / REL-3 | Done | `882ff17`, `a0bbadb`, `e6ab283`, `6eb9c35`, `3b5ad39` | Separate case, capture and carved retention. Wrap carved payloads. Persist derived JA3 evidence. In-process Zeek logs have a seven-day pruning window. Isolated jobs discard full raw Zeek logs with their scratch storage. |
| B6 | Done with limits | `b9c00f4`, `2ba347b`, `0a9fd47`, `cf548ea`, `3b5ad39` | One JA3 catalog. Shared Windows JA3 requires a corroborating JA3S. Capture-derived enrichment depends on actual Zeek fingerprint coverage. |
| B7 | Done | `f2de9d7`, `57fb5bb`, `3b5ad39` | Surface timeout and incomplete-output warnings. Retain valid completed carve output and bounded parser checkpoints. |
| B8 | Done | `f2de9d7`, `094c3bb` | Size the default analysis pool for effective cgroup CPU and memory limits. Compose uses one pool. |
| B9 / REL-1 | Done with limits | `882ff17`, `e6ab283` | Workbench and regular API stream uploads with early length checks and server-provided limits. The agent multipart route retains Starlette spooling before the smaller copy cap. |
| B10 | Done | `b9c00f4`, `4f0919a` | Include public IPv6 in correlation. |
| B11 | Done | `b9c00f4`, `d849837`, `1008f4b`, `5ceeecd` | Resolve actual saved overrides and environment defaults. Recheck the trusted URL and egress policy before provider calls. |
| B12 | Done | `b9c00f4`, `4db593b` | Project browser settings using the canonical secret inventory and a typed response. |
| B13 | Done | `882ff17`, `9fa1206`, `06467a7` | Check lock drift in CI, set a 66% full-suite coverage floor and default bare `make` to help. |
| B14 | Done | `f2de9d7`, `57fb5bb` | Use the native hex decoder and share a TShark read when deep TLS extraction and HTTP carving both need one. |
| B15 | Done | `f2de9d7`, `b714ebb`, `d4085a8` | Interim chart-worker fix superseded by inline SVG. The runtime verifier rejects the removed browser components. |
| B16 | Done | `f2de9d7`, `6eb9c35`, `094c3bb` | Explicit Linux forkserver and spawn fallback also apply to a rebuilt pool. |
| B17 / STRAT-4 / PERF-10 | Done | `882ff17`, `b9aff79`, `b714ebb` | Trim the runtime lock. Keep Brotli and python-dateutil as explicit transitive floors, YAML for profiles and Scapy for test fixtures. |
| Strict JSON and layering | Done | `31562a6`, `882ff17`, `b0d1e7a` | Scrub non-finite values before strict JSON serialization. Enforce the dependency boundaries under the layering test and its compatibility allowlist. |

## Security and reliability

| Item | Status | Integration commits | Result |
| --- | --- | --- | --- |
| SEC-1A | Done | `c8c1c0e` | Scrub native parser environments, set resource limits and migrate the saved configuration key to a dedicated volume. |
| SEC-1B | Done with limits | `3b5ad39` | Default queued workbench and API analyses use disposable network-disabled containers with bounded transfers, verified input snapshots and no fallback. Agent captures keep their own offline launcher. Explicit socket-free host development and operator-requested supporting-PCAP export have separate execution paths. |
| SEC-2 / PERF-5 | Done | `2d98318`, `1008f4b`, `5ceeecd` | Default offline, cap each run at the trusted policy, bound PTR and OSINT, defang rendered report links, and apply the saved policy to operator lookups and model or subscription probes. Local synthesis can still run offline. |
| SEC-3 | Done | `b9c00f4`, `a0bbadb` | OSINT redaction and migration, as listed under B3. |
| SEC-4 | Done with limits | `a0bbadb` | Optional reusable launch token exchanged for a browser session. Workbench deployment still assumes local trust and loopback binding by default. |
| SEC-5 | Done | `a0bbadb`, `b432173` | Escape raw report HTML and validate cited content. |
| SEC-6 | Done | `c8c1c0e` | Reject obsolete binary-path settings in v3. Legacy retains its supported local overrides. |
| REL-1 | Done with limits | `e6ab283` | Streaming, upload limits and disk-backed spool as listed under B9. |
| REL-2 | Done with limits | `2d98318`, `e6ab283`, `5ceeecd`, `3b5ad39` | Job deadline, bounded carve/YARA/PTR, deterministic deadline tests and isolated parser checkpoint recovery. Recovery can keep partial evidence. A retried attempt still starts a fresh parse. |
| REL-3 | Done | `a0bbadb`, `e6ab283`, `6eb9c35`, `3b5ad39` | Split retention and wrapped carve files, as listed under B5. |

## Architecture, frontend and delivery

| Item | Status | Integration commits | Result |
| --- | --- | --- | --- |
| ARCH-1 / ARCH-2 | Done | `31562a6`, `6eb9c35`, `1008f4b` | Four save paths use the shared analysis finalizer. Workbench, worker, broker and legacy persistence use shared analysis inputs. |
| ARCH-3 / FE-1 / STRAT-2 | Done | `b0d1e7a`, `4db593b`, `19fdf41` | Version saved blobs, upgrade on read, move the TLS contract, and guard the typed workbench response models with OpenAPI and generated JavaScript-consumable types. |
| ARCH-4 / ARCH-5 | Done with limits | `d849837`, `59d09c3`, `1008f4b`, `5ceeecd` | Shared run settings, policy resolution, profile hashing and data paths. Preserve the legacy settings UI and compatibility paths. |
| ARCH-6 / QUAL-6 | Done | `b0d1e7a`, `19fdf41` | Split stores behind the repository facade, share SQLite connection policy and apply automatic schema migrations. |
| ARCH-7 / STRAT-7 / PERF-1 | Done | `f2de9d7`, `6eb9c35`, `094c3bb` | Explicit multiprocessing, persisted job kind and a shared jobs service for workbench and API. Agent jobs retain their separate launcher. |
| ARCH-8 / DET-7 | Done | `0a9fd47`, `cf548ea`, `1525d78` | Versioned finding contract, detector registry and profiles, and per-analysis detector versions and profile hash. |
| ARCH-9 / STRAT-3 / DX-11 | Done with limits | `b9aff79`, `b714ebb` | Charts and colors live in reports, and Streamlit is an optional host extra. Deleting `app/main.py` and `app/ui/` remains scoped to v4. |
| STRAT-1 / DX-10 | Done with limits | `15123b6`, `06467a7` | Tagged native amd64/arm64 GHCR release workflow with scan gates, SBOM and provenance. Workflow integration does not establish that a specific image has been published. |
| STRAT-5 / DX-4 / DX-8 | Done | `b9aff79`, `f6ec814` | Package metadata and shared Python version source, CLI entry points, pytest path configuration and Ruff's Python 3.13 target. |
| FE-2 and frontend split / a11y | Done with limits | `6e39374`, `06283ef`, `7d5e232` | Split screens into feature modules, lazy-load heavy views and handle lazy chunk errors. Add keyboard/dialog/reduced-motion coverage and targeted accessibility smokes. |
| FE-11 | Done | `c6eeea6` | Move the frontend into `web/` and retain the Sites hand-off. |
| Frontend flow and browser tests | Done | `7d5e232`, `06467a7` | Add Vitest/Testing Library and Playwright/axe against the FastAPI-served build. Browser smokes run separately from required PR checks. |
| Bilingual manuals and OpenAPI documentation | Done | `88b1375`, `08bf4b2`, `ef12f74` | Add workbench and prebuilt-image guides, generate the Integrations API reference, and check links and schema drift. |
| Staged Ruff and scoped mypy | Done with limits | `f6ec814`, `14966c7` | Run expanded Ruff checks and mypy for `app/pipeline` and `app/api` in the quality gate. SEC-1B files have temporary exclusions. BLE/TRY and broader mypy remain deferred. |
| Router and TanStack Query | Deferred | — | Reassess after the feature split and browser coverage. |
| Full Streamlit removal | Deferred | — | Reserved for v4. |

## Detection and performance

| Item | Status | Integration commits | Result |
| --- | --- | --- | --- |
| DET-1 | Done with limits | `fd00201`, `7b21aa7`, `d22b01d` | Persist available Zeek UIDs, time bounds and frame ranges. Expose copy-ready filters and a bounded, snapshot-hash-verified export. Some findings lack direct packet references. Export requires the original capture and matching hash. |
| DET-2 / DET-3 / DET-4 / DET-6 | Done with limits | `4f0919a`, `cf548ea`, `1525d78`, `7646c5d` | Analyze HTTP and Zeek notices, expose file hashes and correlate IPv6, JA3 and fast flux. Remove unused `IOCScorer`. Preserve ambiguous fixed HTTPS timers and high-volume backup alerts for analyst review and suppression. |
| DET-5 | Done | `0a9fd47`, `cf548ea`, `1525d78` | YAML profiles and scoped benign suppressions with a tamper-evident application audit chain. |
| DET-8 | Done with limits | `1afe22c`, `2ba347b`, `4f0919a`, `7646c5d` | Known-answer corpus gates precision, recall, benign false positives and detection identities on synthetic fixtures. The corpus does not measure field accuracy. |
| STRAT-9 | Done with limits | `6e30c65`, `b432173` | Validate structured LLM output and resolve claims against saved evidence. Persist fallback and insufficient-evidence outcomes. Live LM Studio smoke still needs a successful model response. |
| PERF §4 / DX-9 | Done with limits | `fcd08ba`, `304056d`, `57fb5bb`, `3b5ad39` | Versioned `capture_metrics.perf` and a seeded capture benchmark with detection digest. CPU and RSS are interval/high-water measurements. The checked-in host baseline excludes the container and queue overhead. |
| PERF-2 | Done | `57fb5bb` | Zeek-first TLS with deep extraction only when needed. Fuse deep TLS and carving when both require TShark. Keep stage timings and test digest parity. |
| PERF-7 | Done | `49450fa` | Precompute dashboard summaries at persistence and compress bootstrap responses. |
| PERF-8 | Done | `49450fa` | Build evidence snapshots outside the write transaction and bulk-insert rows. |
| PERF-9 | Done with limits | `49450fa` | Use keyset IOC-feed paging with stable boundaries. Keep deprecated numeric offsets. |
| STRAT-8 | Done | `b714ebb`, `d4085a8` | Inline SVG charts for PDF and no runtime Chrome or Kaleido. Failed chart conversion is reported in the PDF. |
| DX-2 | Done with limits | `9fa1206`, `06467a7`, `f6ec814` | Required `test` combines `quick` and `python-fast`. Native build/acceptance/scans, corpus, benchmark and browser jobs report separately. The target turnaround is a CI design goal. |

The review names additional source-lens IDs in its method section. The
checked-in phased plan does not define separate acceptance items for the
remaining IDs. Their numbers alone do not establish implementation status.
Broader proposals such as capture-ingest hashing, normalized technique
relations, sensor imports, distributed operation and resume across retries
remain outside the merged scope. The fused read, bounded Zeek ingestion,
batched progress updates and coordinated enrichment address the related
pipeline and runtime work identified in the earlier research.

## Final verification (2026-12-01)

- Host gate on the final integration head: `make verify` (Ruff, scoped mypy,
  full pytest with coverage) passed with 2,782 tests and 78.28% coverage. The
  frontend build, 144 `test:ui` tests, 11 Vitest tests, `typecheck:ui` and the
  four Playwright/axe smokes passed with a Docker socket present on the host.
- Canonical image gate on `92d0aa0`: the `test` image passed its in-image
  Ruff and pytest run (2,762 passed), and the runtime candidate passed
  `verify_runtime.py`, the worker-isolation control and the offline native
  parser/chart/PDF controls.
- SEC-1B live acceptance on `92d0aa0`: uploads through the workbench and the
  Integrations API each ran in a parser container with `NetworkMode=none`, a
  read-only root, `CapDrop=ALL` and UID/GID 1000, and were removed afterwards.
  In-process parsing was refused while the Docker socket was mounted.
- Changes after that acceptance: missing job-container configuration now fails
  closed with an actionable error, the e2e harness and host-development Make
  targets select the explicit in-process mode, and the in-process guard was
  scoped as described below. Their own gates passed; see the merge log. The
  canonical `test` image was rebuilt on the final head (`bfccacd`) and passed
  in-image Ruff and pytest (2,780 passed, 78.23% coverage).

## Known follow-ups and accepted limits

- Rerun the live LM Studio smoke after addressing the 120-second request
  timeout. The tested model returned a fallback narrative. Longer or
  configurable timeouts and streaming remain follow-ups.
- Wolfi package installs are resolved from the signed APKINDEX captured at
  the start of the build. Later stages install those files with the network
  disabled, and the cache key still includes that index id. If adding
  actionlint, use a version that recognizes the configured GitHub concurrency
  queue.
- Audit the deferred Ruff rule families (`BLE`, `TRY`) and widen mypy beyond
  `app/pipeline` and `app/api`. The temporary SEC-1B exclusions were removed in
  the second lint pass. Native runtime and release scans still have their own gates.
- Re-measure the host benchmark on a quiet machine. The 2026-12-01 baseline
  shows the 10 MiB median wall time rising from 1.03 s to 1.67 s while
  100 MiB improved by 11%; it was recorded while other agents were active, so
  profile the small-capture fixed overhead before drawing conclusions.
- In-process host parsing is an explicit, visibly marked development mode. On
  Linux it is refused whenever a Docker socket is configured or visible; on
  macOS and Windows hosts it is allowed only with the explicit opt-in.
- Overlapping stage times cannot be summed. Synthetic corpus performance,
  host benchmark results and fixture digest parity do not establish analyst
  accuracy or end-to-end throughput on production captures.
- Packet exports and retained raw inputs follow the capture TTL and hash
  verification. Full Zeek logs from isolated analysis are temporary. Old
  analyses retain the evidence they originally saved and may lack derived
  JA3 or packet references.
- Documentation, API reference drift and links use the documentation gate.
  Canonical Docker and multi-architecture runtime acceptance are separate
  execution records.
