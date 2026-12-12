# PCAP Hunter — multi-model architecture & improvement review

> This document records the project at the revision reviewed. For current installation, clone the repository and run `make docker-up` as shown in the [quick start](../../README.md#quick-start).

Date: 2026-11-30 (Asia/Taipei). Tree reviewed: `ninedter/pcap-hunter` branch `claude/post-3.1-improvements` @ `b0cb2c9` (= v3.1.0 + open PR #24, CI green, mergeable). Research only — no application code was changed by this review.

Companion document: [`2026-10-03-improvement-research.md`](2026-10-03-improvement-research.md) (earlier research pass at `f0035e9`, which this review builds on and re-checks).

## Status and how to continue

- **State:** review delivered; **no phase has been picked or started.** Every finding below is unimplemented.
- **Where this lives:** branch `claude/multimodel-review-2026-11`, cut from `b0cb2c9`. It contains only `docs/reviews/`, so it can be rebased onto anything.
- **Recommended next step:**
  1. Merge PR #24 (`claude/post-3.1-improvements`). All file:line references are against its tree.
  2. Start **Phase 0** (the B1–B17 table) on a fresh branch from the updated `main`.
- **Line numbers drift.** References are exact at `b0cb2c9`. On a newer base, re-locate each one by symbol, not by line.
- **Overlapping in-flight work:** branch `claude/llm-subscription-auth` (17 local commits on top of `b0cb2c9`, unpushed as of 2026-11-30) adds subscription-CLI LLM auth. It touches several files this review targets:
  - `app/api/queue.py`
  - `app/web/app.py`
  - `app/utils/config_manager.py`
  - `app/llm/providers.py`
  - `prototype-friendly-ui/src/App.jsx` and `workbench.js`
  - `Dockerfile`, `Makefile`, `docker-compose.yml`

  Land or rebase it before Phase 0/2 work on those files. In particular, B11/B12, ARCH-1/4 and FE-2 all edit the same regions.
- **Verification gate for any implementation:** `make docker-verify` (Docker is canonical; host Python is fragmented). Add one regression test per bug, using production-shape data per AGENTS.md.

## Method

Eight read-only reviewers, two per available model, each with a distinct lens; each was given the 2026-10-03 research report and told not to repeat it except to state whether an item is still open. The two architecture lenses were deliberately split across models (Opus = internal backend layering, Fable = whole-system framework strategy) to get independent opinions on the area the user emphasised.

| Lens | Model | Tool calls | Report IDs |
|---|---|---|---|
| Backend architecture & layering | Opus 5.5 | 86 | ARCH-1…9 |
| Security & reliability | Opus 5.5 | 101 | SEC-1…6, REL-1…3 |
| Framework & platform strategy | Fable 5.2 | 27 | STRAT-1…9 |
| Performance & scalability | Fable 5.2 | 39 | PERF-1…10 |
| React frontend & UI↔API contract | Sonnet 5.5 | 9 | FE-1…11 |
| Detection engineering & SOC value | Sonnet 5.5 | 19 | DET-1…10 |
| Code quality / static hygiene (measured) | Haiku 5.5 | 12 | QUAL-1…8 |
| Testing, CI, DevEx, packaging, docs | Haiku 5.5 | 17 | DX-1…12 |

**Verification.** After the reviewers finished, I re-checked the highest-impact claims directly against the code (marked ✅ below). Items not marked were verified by the reviewer who raised them (they cited file:line) but not re-checked by me.

## Executive summary

PCAP Hunter's platform shape is right for a local-first SOC tool. It has one hardened image, a web workbench and Integrations API split along a real trust boundary, a thin React SPA, SQLite, and supply-chain controls that are stronger than most. No reviewer recommended replacing a major technology. That includes Celery, DuckDB/polars, SQLAlchemy, LangChain, a TypeScript rewrite, Tailwind and SSE, all of which were explicitly rejected with reasons.

The problems sit between the layers:

1. **There is no application/service layer.** Analysis finalisation, settings resolution, and YARA, OSINT and LLM stages live inside `app/api/queue.py`. Four different code paths assemble a saved `Analysis`, and they produce different results. That gap has already caused verified bugs (see B1 and B2).
2. **Contracts are untyped end to end.** Pipeline stage output is loose dicts, persisted blobs have no `schema_version`, and the `/api/ui` payload has no response models while the SPA mirrors about 70 fields by hand. This is the root cause of the repeated shape-mismatch bug class recorded in AGENTS.md.
3. **"Legacy" Streamlit is still load-bearing.** The production PDF imports its charts and colours from `app/ui/`. Streamlit ships in the runtime image and lock, along with its transitive dependencies (pyarrow, pydeck, protobuf and others). It also forces duplicated logic across surfaces.
4. **Security: untrusted captures are parsed inside the privileged, networked UI/API containers.** The hardened per-job container is used only for agent submissions. No per-run egress policy exists, so rDNS PTR lookups for every public IP always run.
5. **Detections can't be traced back to packets, and nothing measures how accurate they are.** There are no Zeek `uid`s, frame ranges or `EvidenceRef`s. Five Zeek logs are collected but never analysed, and there is no labelled corpus with precision/recall gates.
6. **Nothing is measured.** Per-stage timings exist in memory but aren't persisted, and there is no benchmark harness.

## Where the models converged independently

These themes were raised by reviewers on different models, which raises confidence that they're the right priorities.

| Theme | Raised by | Status |
|---|---|---|
| Untyped UI↔API contract → Pydantic response models + `openapi-typescript` + `// @ts-check` (no TS rewrite) | Sonnet FE-1, Fable STRAT-2, Opus ARCH-3 | ✅ no `response_model` in `app/web`; `state.py` returns `dict[str, Any]` |
| Retire Streamlit; first move `app/ui/charts.py` + `colors.py` into `app/reports/` | Opus ARCH-9, Fable STRAT-3, Haiku DX-11/QUAL | ✅ `pdf_generator.py:19,473-564` import `app.ui.*` |
| Dead or duplicate engines: `IOCScorer`, conflicting JA3 labels, 4 STIX builders, 4 SQLite connection setups | Haiku QUAL-1/3/4/6, Sonnet DET-4 | ✅ JA3 conflict; ✅ `IOCScorer` has no runtime callers |
| Unused runtime dependencies | Fable STRAT-4, Fable PERF-10 | ✅ no import in `app/` of matplotlib, pyshark, scapy, ujson, tqdm, yaml, dateutil, brotli |
| `pyproject.toml` has no `[project]` (no installable package, `PYTHONPATH=.` everywhere, version in about 6 places) | Fable STRAT-5, Haiku DX-4/DX-8 | ✅ |
| Publish a multi-arch image to GHCR (every user currently pays the Zeek/TShark source build) | Fable STRAT-1, Haiku DX-10 | ✅ no push step in CI |
| Two process pools (web + API), one per process, against a 2-CPU/4 GB container | Fable STRAT-7/PERF-1, Opus ARCH-7 | ✅ |
| rDNS unbounded, runs even with OSINT off | Fable PERF-5, Opus REL-2, Opus SEC-2 | ✅ `queue.py:300-307` |
| Detector registry + `Finding` contract + version stamping | Sonnet DET-7, Opus ARCH-8 | ✅ runner hard-codes stages |
| Per-stage timing/RSS persisted with each analysis | Fable PERF §4, Haiku DX-9 | INFERRED (reviewer: no timing persistence in `app/database`) |

**Disagreements and how I resolved them**

- **Router and TanStack Query in the SPA.** Sonnet: adopt them later, after tests. Fable: not recommended. → **Defer.** Both agree the typed contract and the `App.jsx` split come first. Revisit once the Playwright smokes exist.
- **One worker process vs two pools.** Fable: one worker process owning the pool, with web and API only enqueueing. Opus: keep the pools, but add an explicit `mp_context`, a `jobs.kind` column and an optional global running-job cap. → **Do Opus's small fixes now.** Take Fable's consolidation as a Phase-4 bet once a service layer exists. Both agree, and so does the security reviewer: **do not merge the HTTP surfaces.** The loopback-trust vs key-auth split is a security feature.
- **Columnar storage (Parquet/DuckDB).** The 2026-10 research said to evaluate it after profiling. Both Fable reviewers now say no: evidence is already in indexed SQLite tables, and the real cost is Python object construction, not the frame library. → **Not recommended.**

## Verified bugs and quick fixes (Phase 0 batch)

All small, independent of one another, and suitable for one or two PRs.

| # | Bug / gap | Evidence | Check |
|---|---|---|---|
| B1 | **Agent-submitted analyses lose the beacon table in the PDF.** The broker stores beacons only in `session_artifacts`; the PDF route reads `features["beacon_records"]`. The UI falls back across both, so the UI and the PDF disagree. | `agents/spool.py:499` vs `api/routers/cases.py:98`; worker path sets both (`queue.py:666,678`) | ✅ |
| B2 | **Correlations and timeline are never persisted.** `Analysis` has no field for them; the workbench always sends `attack_timeline: []`; the workbench/API PDF omits the correlation, timeline and geo sections that the legacy PDF had. | `database/models.py:144-170`; `web/state.py:888` | ✅ |
| B3 | **Shodan API key can be persisted into case evidence.** The key is a query parameter, and `str(e)` of a requests `ConnectionError` includes the full URL with `?key=…`. That error is stored as `_error` in `analysis.osint` and returned by the case APIs. | `pipeline/osint.py:537-539, 386` | ✅ code; format proven by reviewer's offline probe |
| B4 | **Deleting a case leaves workbench uploads on disk.** Delete unlinks `{case_id}.pcap`; uploads are named `{case_id}_{n}.pcap[ng]`. | `api/routers/cases.py:183` vs `web/app.py:583` | ✅ |
| B5 | **README promises 7-day pruning, but compose disables it.** `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` turns off both GC and run-dir pruning. Carved malware also accumulates raw in `./data/carved`. | `docker-compose.yml:13,43`; `README.md:202,358,540` | ✅ |
| B6 | **Same JA3 hash, different malware family.** "Cobalt Strike" in one module vs "Emotet"/"TrickBot" in the other. Make `ja3.py` the single source. | `pipeline/ja3.py:21,27` vs `threat_intel/attack_mapping.py:673-674` | ✅ |
| B7 | **TLS extraction timeout silently returns `[]`** with no pipeline warning; a carve timeout drops results whose files were already written. | `pipeline/tls_certs.py:437-439`; `carve.py:156-159` | ✅ TLS |
| B8 | **Worker count ignores the container limit.** `os.cpu_count()//2` workers against `cpus: 2, mem_limit: 4g`, so batch OOM risk. | `api/settings.py:46,52`; `docker-compose.yml:22-23` | ✅ |
| B9 | **Upload limits can't work in Docker.** Client allows 1 GB/file and 5 GB/batch, server allows 2 GiB, but `/tmp` is a 1 GiB tmpfs that Starlette spools the whole multipart body into before the size check runs. | `uploads.js:5-7`; `compose:19,51`; `web/app.py:382-399` | ✅ limits/tmpfs |
| B10 | **IPv6 dropped from correlation** (`is_public_ipv4` only), even though OSINT and STIX handle IPv6. | `analysis/correlation.py:370` | ✅ |
| B11 | **Dead LLM env fallbacks in the worker.** `DEFAULT_CONFIG` always supplies `cfg_llm_provider="lmstudio"`, so `os.getenv("LLM_PROVIDER")` can never win (same for model, language and context-window env vars). Tests stub `load()` without defaults, which hid it. | `api/queue.py:412-437`; `config_manager.py:41` | ✅ default value |
| B12 | **Latent fail-open on the secret list.** `public_config()` keeps its own copy of the secret key set instead of `SENSITIVE_KEYS`; a new secret added only to the latter would be sent decrypted to the browser. | `web/state.py:909-918` vs `config_manager.py:25` | ✅ |
| B13 | **CI gaps.** `make lock-check` never runs in CI, so a Dependabot or hand edit to `requirements-*.txt` merges with stale locks; there is no coverage floor (the earlier 58% gate is gone); bare `make` runs `install`. | `ci.yml`; `Makefile:15` | ✅ |
| B14 | **Carve hex validation runs per character in Python** before `bytes.fromhex` (which already validates); reviewer probe: about 90× slower, about 6 s GIL-held per 100 MB body. | `pipeline/carve.py:17` | ✅ code |
| B15 | **One headless-Chrome launch per PDF chart** (up to 8) because no kaleido sync server is started. | `reports/chart_images.py:57,97` | reviewer probe on kaleido 1.2.0; INFERRED for the pinned 1.5.0 |
| B16 | **No explicit multiprocessing start method.** Workers fork from a multi-threaded uvicorn process (the inherited-lock bug in PR #24 was this class); Python 3.14 changes the Linux default. | `api/queue.py:858,910` | ✅ |
| B17 | **Eight runtime dependencies are never imported by `app/`** (pyshark and scapy also pull lxml, compiled from source). | `requirements-runtime.txt` | ✅ (check `brotli`/`dateutil` aren't deliberate transitive security floors first) |

## Security & reliability (beyond Phase 0)

| ID | Finding | Impact | Effort |
|---|---|---|---|
| SEC-1 | **Untrusted captures are parsed in the privileged UI/API containers.** Parser subprocesses inherit the full environment (no `env=` at `zeek.py:48,64`, `carve.py:87`, `pyshark_pass.py:117`, `tls_certs.py:332` ✅). Those containers hold `PCAP_HUNTER_API_KEY`, the config plus its Fernet key in the shared home volume, and outbound network. A dissector memory bug would mean every key and every case is exposed, plus persistence by repointing the LLM endpoint. The hardened agent job container (network none, read-only root, dropped capabilities, uid 1000) already exists but is only used for agent jobs. | H | A: S (env scrub + rlimits); B: M (route all uploads through the job container) |
| SEC-2 | **No per-run egress policy.** Workbench runs hard-code `osint_enabled: True` (`web/app.py:404` ✅), and PTR lookups run for every public IP even with OSINT off. An adversary watching their own `in-addr.arpa` zone sees the SOC's lookups. Proposal: `egress_policy = offline / intel-only / full` per case, recorded in provenance, plus defanged links in rendered LLM output. | M–H | S–M |
| SEC-4 | **The workbench `/api/ui` is unauthenticated.** The Host allow-list stops browsers, but any local non-browser client can mint agent credentials, repoint the LLM endpoint and read all evidence. Low risk on a single-user laptop; high on shared VMs or jump hosts or if `0.0.0.0` is published. Proposal: a per-launch token exchanged once for an HttpOnly cookie (Jupyter-style). | H if exposed | S–M |
| SEC-5 | **PDF narrative accepts raw HTML from LLM output.** `markdown.markdown` passes HTML through, guarded only by a regex blacklist, so injected capture strings can forge report content. The React path is safe. Escape before converting markdown. | L–M | S |
| SEC-6 | `cfg_zeek_bin` / `cfg_tshark_bin` are accepted by v3 settings but ignored by v3 workers, while the legacy UI honours them. Remove them, or allowlist the paths. | L | S |
| REL-2 | **No job-level time budget.** Carving has no file-count or size cap and no deduplication; YARA allows 60 s per file with no total; rDNS takes up to 2 s per IP with no negative cache. Reviewer arithmetic: about 50k public IPs on an air-gapped VM ≈ 10,000 s of rDNS. Proposal: per-job deadline → partial result; carve caps + sha256 dedup; rDNS top-N + breaker. | M | M |
| ARCH-4 | One settings resolver for all surfaces. Streamlit `save_config` skips validation and the LLM key-origin binding that the web app enforces. | H | S–M |

Controls the security reviewer rated solid: Host allow-list + Origin/`Sec-Fetch-Site` + JSON-only (blocks CSRF and DNS rebinding), strict CSP, the agent sandbox design, PDF URL fetcher blocking `file://`/network, LLM key origin binding, no shell subprocesses, hash-locked pip + SHA-pinned actions + digest-pinned bases + Trivy gate.

## Target architecture (merged from the Opus + Fable proposals)

```
 ghcr.io/…/pcap-hunter:<ver>  (amd64+arm64, SBOM, provenance) FROM pcap-hunter-native:<zeek>-<tshark>
 ┌──────────────────────────────────────────────────────────────────────────────┐
 │ web/ (React+Vite, JS + generated .d.ts, @ts-check)  ──build──▶ static bundle  │
 │                                                                              │
 │ ADAPTERS (HTTP/MCP only)                                                     │
 │   app/web  (127.0.0.1, loopback trust,     app/api (/api/v1, key auth,       │
 │            launch token, CSP, Pydantic)            rate limit, OpenAPI)      │
 │   app/agents/{routes,mcp}                  app/ui (frozen → optional extra)  │
 │                         └───────────┬───────────┘                            │
 │ app/services/  submission · analysis(run_job) · finalize_analysis ·          │
 │                reports · settings(RunSettings.resolve) · paths · egress      │
 │        │                                  │                                  │
 │ app/jobs/ (SQLite queue, forkserver,      ENGINE: app/pipeline (+Stage       │
 │   jobs.kind, global cap, recovery)          registry, Detector protocol)     │
 │        │                                  → app/analysis → app/threat_intel  │
 │        ▼                                  app/llm (schema-validated,         │
 │  isolated parser container                  evidence-cited output)           │
 │  (network none, ro, no secrets)           app/reports (+charts from ui; SVG) │
 │                                                                              │
 │ app/contracts/  versioned dataclasses · upgrade-on-read · strict JSON encoder │
 │ app/database/   migrations (PRAGMA user_version) · Case/Analysis/Job stores   │
 │ app/infra/      config_manager · caches · opsec · binary discovery            │
 └──────────────────────────────────────────────────────────────────────────────┘
 Rule: dependencies point downward only. Nothing imports an adapter; database never
 imports agents; reports never imports ui. Enforce with tests/test_layering.py
 (AST import graph + shrinking allowlist).
```

## Phased roadmap

Sizes are relative planning estimates (S/M/L), not commitments.

**Phase 0: correctness and hygiene batch (S; 1–2 PRs)**
B1–B17 above. Additions:
- `tests/test_layering.py` guard
- strict blob encoder (`allow_nan=False` after non-finite scrub)
- `.DEFAULT_GOAL := help`
- coverage floor measured once in Docker

Acceptance: `make docker-verify` green; a regression test per bug; `make lock-check` running in the `quick` job.

**Phase 1: security and OPSEC (M)**
- SEC-1A: scrubbed `env` + `setrlimit` on every parser subprocess; config key out of the shared home volume.
- SEC-3/B3: error redaction plus a migration for existing rows.
- SEC-2: egress policy with an `offline` default (rDNS, OSINT, cloud LLM behind it), recorded in provenance.
- SEC-5: escape HTML before converting markdown.
- REL-1/B9: disk-backed `TMPDIR`, early `Content-Length` rejection, streaming upload writes, limits served by the server.
- REL-2: job deadline → partial result; carve, YARA and rDNS caps.
- REL-3: retention split into case / capture / carved TTLs; carved files stored wrapped.

Acceptance: an offline run makes zero DNS/HTTP calls (test); a parser child cannot see `PCAP_HUNTER_API_KEY` (acceptance test); a 1.5 GB upload either succeeds or is rejected before transfer.

**Phase 2: architecture foundation (M–L)**
1. `app/services/` and a single `finalize_analysis()` used by all four writers (ARCH-1/2); persist correlations and the timeline. Keep re-export shims for test patch targets.
2. `app/contracts/` with `schema_version` on every blob and upgrade-on-read; move `certificate_alerts_from_analysis` there (breaks the pipeline↔analysis import cycle) (ARCH-3).
3. `RunSettings.resolve()` + `run_profile()` + one `paths` module rooted at `DATA_DIR` (ARCH-4/5).
4. `database/migrations.py` on `PRAGMA user_version`; split the 1,445-line repository behind the existing facade; one `connect_sqlite()` helper (ARCH-6, QUAL-6).
5. `forkserver` + `jobs.kind` column (ARCH-7).
6. UI contract: Pydantic response models for bootstrap, jobs, settings and evidence; OpenAPI snapshot test; generated `.d.ts`; `tsc --checkJs --noEmit` in `quick` (FE-1/STRAT-2).

Acceptance: one code path builds every `Analysis`; the UI and PDF agree for agent, worker and legacy saves; CI fails on contract drift.

**Phase 3: legacy retirement, packaging, frontend (M)**
- Move `charts.py`/`colors.py` → `app/reports/`; Streamlit becomes an optional `legacy` extra outside the runtime lock and image; delete `app/main.py` + `app/ui/` in v4 (ARCH-9/STRAT-3).
- `pyproject.toml` `[project]` + console scripts (`pcap-hunter web|api|agent-supervisor|analyze`) + pytest `pythonpath`; ruff `target-version = "py313"`; single version source (STRAT-5, DX-8).
- GHCR multi-arch publish on `v*` tags with SBOM + provenance (STRAT-1).
- Rename `prototype-friendly-ui/` → `web/` (11 touch points, listed in FE-11; do it right after a release with no open PRs); decide whether the Sites hand-off (`worker/`, `dist/server`, `.openai/`) is still needed.
- Split `App.jsx` (1,188 lines, 64 `useState`) by feature folder, one screen per PR; lazy-load Dashboard and the map (about 600 KB of recharts and map code currently in the initial path); a11y quick wins (reduced motion, `<dialog>`, keyboard tabs).
- Vitest + Testing Library for 5 flows; 3–4 Playwright smokes with axe against the FastAPI-served build.
- v3 workbench user manual (the en/zh-TW manuals still describe Streamlit); generate `docs/API.md` from OpenAPI.
- Staged Ruff expansion: Stage 1 `UP,B,SIM,S110,B904,B905,RUF013,PERF401` (about 200 low-churn changes); BLE/TRY later; mypy on `app/pipeline` + `app/api` first (mypy 2.3 is already on the host).

**Phase 4: detection value (M–L)**
1. **Evidence lineage:** `EvidenceRef {source, uid, frames, t0, t1, src, dst}` on every finding; carry Zeek `uid`s; copy-ready `tshark -Y` / `zeek-cut` filters in the UI (DET-1; still open from the 2026-10 research).
2. **`Finding` contract + `Detector` registry** with `{detector: version}` + profile hash stored per analysis (DET-7/ARCH-8).
3. **Known-answer corpus** `tests/corpus/{benign,malicious}/<case>/` (Zeek JSON fixtures + `labels.yaml`) with per-detector precision/recall/benign-FP gates. Required before any further threshold tuning (the 0.15→0.8 web-port beacon prior has no population-level test) (DET-8).
4. **Use data already collected:**
   - `notice.log` surfacing
   - `files.log` hashes → IOC export
   - `http.log` detector (IP-literal Host, rare UAs, POST-periodic URIs, cleartext Basic auth)
   - `ja3` + `fast_flux` signals in correlation
   - IPv6 in correlation
   - delete `IOCScorer`
   (DET-2/3/4/6)
5. **Detection profile YAML + analyst "mark benign" suppressions** with audit (DET-5).
6. **LLM: schema-validated, evidence-cited claims** resolved server-side against evidence records (STRAT-9; still open from the 2026-10 research).

**Phase 5: bigger bets (each needs measurement first)**
- **Instrumentation + benchmark harness FIRST:** a `StageTimer` (wall time, child CPU, max-RSS, bytes, partial flags) persisted under `capture_metrics["perf"]`, plus `scripts/bench_pipeline.py` with seeded 10 MB/100 MB/1 GB fixtures and a detection digest that must stay unchanged (PERF §4).
- SEC-1B: all uploads parsed in the isolated job container.
- One worker pool owned by a jobs service (STRAT-7).
- Fused TLS + carve tshark pass behind a parity gate (PERF-2); Zeek-first TLS with deep extraction on demand.
- Bootstrap dashboard memoisation / precompute at persist time + `GZipMiddleware` (PERF-7); `executemany` evidence snapshot outside the write transaction (PERF-8); keyset IOC-feed paging (PERF-9).
- SVG charts → drop kaleido + Chrome from the image (STRAT-8).
- CI fast/slow path split: PR feedback under about 10 minutes warm vs the current 8 minutes warm / about 53 minutes cold (DX-2).

## Deliberately not recommended (with consensus)

- Celery/RQ/Dramatiq/Huey: they need a broker and lose the owner/boot recovery semantics; the real queue issues are small (Opus).
- SQLAlchemy + Alembic: too heavy for about 20 tables; a `user_version` runner is enough (Opus).
- DuckDB/Parquet/polars/orjson: no measured bottleneck, and the real cost is Python object construction (both Fable reviewers).
- Full TypeScript rewrite, Tailwind/CSS-in-JS, SSE/WebSockets, table virtualisation: churn without measured payoff (Sonnet, Fable).
- LangChain/LiteLLM: two SDKs behind a small protocol is less surface (Fable).
- Merging the web and API HTTP apps: the trust split is a security feature (Fable, Opus ×2).
- Sigma/Suricata/Zeek-script ingestion and ML scoring: only after the `Finding` contract + corpus exist (Sonnet).
- Hand re-tuning the PR #24 thresholds: wait for the corpus (Sonnet).

## Notes on the review process

- **Model observations:**
  - Opus went deepest: 86–101 tool calls, and it found the real cross-path bugs (B1, B2, B3, B11).
  - Fable was strongest on strategy and backed its performance claims with micro-probes.
  - Sonnet was efficient and domain-solid.
  - Haiku produced fast, accurate measurements (ruff statistics, counts, CI timings) and corrected its own mis-count of the legacy line total.
- **Housekeeping:**
  - One Haiku reviewer left an empty `/tmp/ast_len.py` outside the repo; I removed it.
  - All reviewers reported a clean `git status`, except for one new untracked file, `app/llm/subscription_cli.py`, which appeared at 00:47 during the review. It came from a separate interactive session working in the same checkout. That work has since been committed on `claude/llm-subscription-auth` (see "Status and how to continue"). None of the reviewers wrote it.
