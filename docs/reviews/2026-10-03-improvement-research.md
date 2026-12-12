# PCAP Hunter: functionality, performance, and growth research

> This document records the project at the revision reviewed. For current installation, clone the repository and run `make docker-up` as shown in the [quick start](../../README.md#quick-start).

Research date: 2026-10-03, Asia/Taipei. Status: accepted after supervised research, main-source integration, and independent read-only verification.

> Archived copy, imported unchanged on 2026-11-30 so the follow-up review is self-contained. Several items below were fixed by PR #24. For the status of each item at `b0cb2c9`, see [`2026-11-30-multi-model-review.md`](2026-11-30-multi-model-review.md).

## Recommendation

Develop PCAP Hunter into a dependable, local-first investigation workbench: quick initial triage, complete searchable evidence, direct packet verification, and reproducible case handoffs. The first release should repair evidence completeness and saved-state truthfulness; the next should make large captures cheaper to process and introduce targeted integrations. Additional detection breadth is useful once analysts can reliably inspect and reproduce each finding.

This is a strategic recommendation, not validated market demand. GitHub stars indicate interest; they do not establish active usage, retention, throughput requirements, or customers' preferred features.

## Scope and evidence

- The supplied workspace contains no Git checkout. A fresh public clone was reviewed at `/tmp/pcap-hunter-research.v79h2k/repo`, default-branch commit `f0035e9a48f4999af5b36b28271574976f8a802e` (2026-08-03). Current source matches the earlier September review, but the conclusions below were rechecked against this clone.
- GitHub API confirms **166 stars, 36 forks, zero open issues/PRs**, and Discussions disabled. The first page of all issues contains 22 entries: 21 PRs and one closed installation issue. That small history does not establish the absence of user problems. [Repository metadata](https://api.github.com/repos/ninedter/pcap-hunter), [issue/PR history](https://github.com/ninedter/pcap-hunter/issues?q=is%3Aissue), [releases](https://github.com/ninedter/pcap-hunter/releases).
- v3.0.0 is the latest published release returned by the API, published 2026-08-13, with no attached downloadable assets. This suggests a prebuilt-image onboarding opportunity, subject to validating installation demand.
- Review includes source inspection, official ecosystem documentation, two isolated source probes, focused Python functional tests, and dependency-free frontend tests. It does not include a browser walkthrough, full Python suite, representative PCAP benchmark, live deployment check, or security certification.

## Build on the existing application

The current application already provides React/FastAPI, parallel PyShark and Zeek processing, concurrent detector stages, bounded upload intake, per-flow sample caps, batch/cross-capture correlation, DNS/TLS/JA3 analysis, beacon/exfiltration heuristics, YARA, cached OSINT, persistent cases/notes, ATT&CK hypotheses, local/cloud LLMs, and structured/report exports. It also has a persistent queue with atomic claims, heartbeats, timeouts, stale-job recovery, and cancellation of queued jobs. These should be extended rather than proposed as wholly new features. [Current README](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/README.md).

React's Fast triage/Balanced/Deep inspection presets already exist, but change the PyShark packet cap (50,000 / 200,000 / unlimited). They do not select a different set of stages: `_pipeline_options` enables Zeek, PyShark, carving, YARA, OSINT and pre-count. Thus a substantive fast-triage mode is still an opportunity, while claiming there are no profiles would be wrong. [Profile implementation](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/prototype-friendly-ui/src/App.jsx#L929-L938), [effective run options](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/web/app.py#L92-L104).

## Highest-priority improvements

Relative sizes below are planning estimates: S = a localized change; M = coordinated API/UI/data work; L = multiple components or migration. They are not delivery commitments.

| Order | Improvement | Analyst benefit | Size | Dependency and acceptance |
|---|---|---|---|---|
| 1 | Complete evidence queries and accurate totals | Search finds evidence anywhere in the analyzed dataset | M | Server-side filtering/pagination; a critical IOC after position 100 must be searchable and included in full-data alert totals |
| 2 | Truthful completion and coverage | Users know whether evidence is saved, incomplete, or unavailable | S–M | Separate pipeline completion from durable persistence; inject save failure and verify no “autosaved” claim |
| 3 | Explicit case/analysis selection | Reopen older investigations without switching context accidentally | M | Stable analysis IDs in query/state; refresh and new job completion preserve the selected analysis |
| 4 | Lightweight progress and cached summaries | Historical investigations stay responsive during new runs | M | Summary-only case listing, selected-analysis API, job-only polling; progress polling must not decode historical evidence blobs |
| 5 | Real triage/deep-analysis stages and reusable extraction | Faster first useful result; avoid needless repeated decoding | M–L | Persist effective profile/limits/tool versions; benchmark fast mode and disclose omitted coverage; validate deep-mode evidence parity |
| 6 | Finding → session → packet drill-down | Confirm detector and AI claims directly | L | Stable finding/flow/frame identifiers, capture hash, UTC timestamps; export a bounded supporting PCAP and verify it in Wireshark |
| 7 | Restart-safe retry, checkpoints, and integrity manifests | Long analyses and case handoffs survive interruption | L | Checkpoints keyed by capture/options/tool versions; restart tests; immutable hashed manifests and retention holds |
| 8 | Zeek/Suricata imports, playbooks, and baselines | Fit existing SOC workflows and reduce analyst repetition | M–L | Define source provenance and joins first; compare detector quality on known benign/malicious fixtures |

### 1. Evidence completeness is the first correctness issue

`_evidence_rows` limits React's inventory to 100 IOCs; `_raw_flow_rows` defaults to 250 flows; OSINT rows are also capped at 100. React filters and CSV export operate on those provided rows. This affects the React payload and does not mean the underlying analysis or authenticated IOC feed has lost all later evidence. Dashboard elevated-alert totals are calculated from the capped inventory. [Payload limits](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/web/state.py#L327-L403), [alert calculation](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/web/state.py#L463-L474).

Introduce analysis-scoped evidence/flow queries, cursors, full-data counts, explicit sampling metadata, and exports that use the query rather than a browser subset. Reuse existing IOC-feed query/pagination work where applicable. Keep chart summaries bounded, but distinguish exact totals, top-N visual summaries, and samples.

### 2. Make saved-state and verdict language reliable

`_persist_analysis` catches errors and adds a warning; the worker then calls `complete_job`. React declares completed runs autosaved without checking a durable analysis ID. Its findings summary also treats zero elevated IOC alerts as “No elevated risk detected,” even though YARA/beacon/TLS inputs affect other risk calculations. [Persistence behavior](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/api/queue.py#L401-L476), [completion](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/api/queue.py#L565-L580), [UI status/verdict](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/prototype-friendly-ui/src/App.jsx#L377-L426).

Represent complete, partial, failed, skipped, and evidence-saved states explicitly; derive verdicts from a consistent full-data summary and coverage. Persist the analyst checklist: the current “2 of 6 reviewed” count and first two checked boxes are fixed defaults. Preserve existing ATT&CK dispositions and notes; extend workflow state rather than duplicating it. [Checklist](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/prototype-friendly-ui/src/App.jsx#L762).

### 3. Fix analysis navigation and refresh costs together

Bootstrap chooses the latest analysis among at most 100 listed cases; saved-analysis rows do not activate an older analysis across React. Both latest-selection and case serialization hydrate full cases. While a job is active, the client fetches the entire bootstrap every 1.6 seconds; dashboard rebuilding also traverses flows and packet samples. These are source-observed repeated operations; their latency impact still needs profiling. [Case selection/hydration](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/web/state.py#L43-L92), [polling](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/prototype-friendly-ui/src/workbench.js#L66-L94), [summary work](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/web/state.py#L476-L525).

Use lightweight case summaries, explicit selected-analysis retrieval, cached summaries versioned by analysis/filter, and a job-status endpoint. Begin with incremental polling; evaluate SSE only if it improves measured behavior. Keep SQLite for case metadata. Evaluate Parquet plus DuckDB for bulky flow/event evidence after profiling: DuckDB supports column and filter pushdown, but introduces file lifecycle, schema, and concurrency concerns. It is a prototype option, not a necessary immediate database migration. [DuckDB Parquet documentation](https://duckdb.org/docs/lts/data/parquet/overview).

### 4. Link findings to source traffic

Assign durable finding IDs and evidence references containing analysis ID, capture hash, flow/session identifiers, full UTC time range, and frame references when available. Offer decoded packet details, bounded stream views, and a supporting-PCAP export. TShark provides display filters and selected-field output; Arkime exposes session packet and PCAP APIs, demonstrating the value of this workflow. Neither source proves that a packet index is already present in PCAP Hunter. [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html), [Arkime API](https://arkime.com/apiv3).

Prioritize accurate lineage before a complex graph. Packet-level reconstruction must account for bidirectional sessions, reassembly, fragments, duplicate captures, and PCAPNG differences; a filtered export may include dependent packets. The analyst should see the selected range and extraction semantics.

### 5. Extend recovery and portable case handoffs

Stale running jobs are marked failed with a resubmit instruction. Add safe queued-job redispatch, idempotent stage checkpoints, retry attempts, and partial results. Checkpoint validity must depend on capture hash, effective options, rule/tool versions, and artifact integrity; changed rules should invalidate dependent detector results rather than reusing stale verdicts. [Current recovery](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/api/queue.py#L597-L644).

Ship a portable investigation bundle: manifest, raw/derived evidence references, findings, review dispositions, notes, report, configuration without secrets, rule/tool versions, and hashes. Include PCAP bytes only when explicitly selected; retention holds must prevent automatic cleanup from breaking retained cases. This builds on the existing input hash and session artifacts; hashes improve integrity verification but do not by themselves establish legal chain of custody.

## Additional features worth validating

- **Evidence-cited AI assistance.** Interactive Q&A already exists in the legacy implementation (`app/llm/qa.py`, `app/ui/layout.py`). Extend it into React with schema-validated answers tied to finding/evidence IDs, query provenance, and an “insufficient evidence” outcome. Start with bounded read-only retrieval; sanitize untrusted capture content and validate references. Keep deterministic findings usable without a model. Useful questions include “why was this connection flagged?” and “what evidence would disprove this hypothesis?”
- **Guided playbooks and environment baselines.** Save reusable DNS-tunnel, beacon, and exfiltration investigations, compare captures/time windows, label approved destinations, and allow expiring suppressions with audit history. Calibrate against benign backups, software updates, polling, CDNs, and shared-host infrastructure. A heuristic score is a ranking signal, not a calibrated probability of compromise.
- **Zeek-log and Suricata EVE import.** Reuse existing sensor outputs and join detections to flows where identifiers/time/address context permits. Mark missing original PCAPs explicitly so analysts do not expect packet reconstruction. Add import adapters before committing to a continuously running sensor product.
- **Modern encrypted-traffic metadata.** IPv6 address extraction already exists in `app/pipeline/pyshark_pass.py`; validate end-to-end IPv6 investigation coverage rather than presenting basic parsing as new. Evaluate QUIC/TLS visibility and JA4 client fingerprint support as a complement to JA3. Test field availability against shipped engine versions; fingerprint matches remain supporting evidence. FoxIO distinguishes BSD-3-Clause JA4 TLS-client fingerprinting from the separately licensed wider JA4+ family; select and document the exact implementation license. [FoxIO licensing FAQ](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md).
- **Local-first analysis policies.** Separate local processing, external OSINT, and cloud AI permissions per case. Preview outbound fields and record provider/time/cache lineage. Screenshot privacy mode is a documentation feature; it does not establish a case's external-data policy.
- **Integration and extension contracts.** Typed detector/provider/importer interfaces, versioned findings, sample plugins, and contract tests let contributors add functionality without editing the pipeline core. Team SSO/RBAC, remote workers, and live capture should follow demonstrated multi-user demand and measured queue/storage limits.

## Performance research and ecosystem synthesis

Official ecosystem documents support these design patterns; the recommended adaptation and product positioning are inferences, not measured superiority.

| Reference | Documented strength | Useful adaptation for PCAP Hunter |
|---|---|---|
| Arkime | Session/facet queries, topology, packet details, PCAP export, history | A consistent finding-to-session-to-packet path, reproducible queries and complete server-side search |
| Malcolm | Selective file extraction/scanning and asset-aware traffic context | Carve only what a selected investigation requires; attach optional local asset/site context |
| RITA / AC-Hunter | Zeek-based behavioral hunting; ranked detection context and investigation views | Explain periodicity, first-seen/prevalence and baseline differences; extend the existing beacon and score explanations |
| Suricata | Structured EVE events with flow IDs, signature IDs and optional PCAP packet counts | Import EVE as corroborating evidence and join to source traffic where reliable identifiers exist |
| Zeek | JSON logs and intelligence-source/context metadata | Import sensor logs with explicit schema, source and observation lineage |

Sources: [Arkime API](https://arkime.com/apiv3), [Malcolm extraction](https://cisagov.github.io/Malcolm/docs/file-scanning.html), [Malcolm asset analysis](https://cisagov.github.io/Malcolm/docs/asset-interaction-analysis.html), [RITA](https://github.com/activecm/rita), [AC-Hunter UI guide](https://docs.activecountermeasures.com/stable/user-interface-guide/), [Suricata EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html), [Zeek logs](https://docs.zeek.org/en/master/tutorial/logs.html), [Zeek intelligence framework](https://docs.zeek.org/en/current/frameworks/intel.html).

PCAP Hunter's potential positioning is a lightweight, local-first case investigation workbench with optional AI and transparent evidence. Validate installation footprint and analyst experience before making comparative “lighter/faster” claims. Borrow workflow ideas and documented interchange formats; copying code or distributing engines requires preserving the applicable component licenses. Upstream `latest` documentation may describe development versions; pin integrations to the supported runtime versions.

The supervised source performance lane identified five additional concrete opportunities. Main review sampled the Zeek loader/cap, repeated pipeline passes, progress commits and IOC feed SQL directly. These are optimization candidates; no speedup has been measured.

| Candidate | Current source behavior | Proposed approach | Validation gate |
|---|---|---|---|
| Reduce repeated capture reads | Counting, field extraction, Zeek, deep TLS, HTTP carving and final hashing can each read the capture; counting prefers capinfos and only its TShark fallback clearly adds another full decode | Hash during streamed intake; reuse metadata; offer Zeek-first TLS summary with explicit deep fallback and deferred carving | Count read bytes/subprocesses; benchmark wall time and RSS at equal selected coverage; test capture mutation and cert/carved-file parity |
| Bound Zeek ingestion before allocation | JSON/ASCII loaders materialize whole logs; runner retains `head(2000)` afterwards | Bounded preview loader plus a separate full-data aggregate/query path, with explicit parser-mode validation | A 100k-row log has memory proportional to the preview bound; preserve DNS/TLS semantics and handle corruption after the cap, ASCII headers and huge rows |
| Coalesce progress persistence | Parse progress updates every 250 packets; callback opens a SQLite connection and commits | Throttle redundant updates while forcing phase boundaries; maintain independent heartbeat cadence | Bounded write rate under concurrent jobs, exact final completion, no stale-job misclassification |
| Budget enrichment and batch work globally | Foreground Streamlit batch processes captures sequentially; background/API work already uses a process pool. Providers run in parallel per indicator, while IP/domain iteration is sequential; API caps IPs, not domains | Shared resource/rate budgets and enrichment state, ranked/capped domains; retain existing background concurrency | Mock provider delays/429 Retry-After; disclose coverage caps; no repeat-call duplication, nondeterministic merged evidence or excessive RSS |
| Improve deep IOC feed pagination | Existing pagination uses grouped SQL with LIMIT/OFFSET; returned analyses' compressed ATT&CK mappings are hydrated | Profile query plans; evaluate stable keyset pagination and normalized/lazy technique relations | No duplicate/missing rows under ties/concurrent inserts; lower measured deep-page latency/RSS |

Source references: [pipeline stages and current log cap](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/pipeline/runner.py#L209-L283), [whole-log allocation](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/pipeline/zeek.py#L77-L112), [streaming field extractor already in place](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/pipeline/pyshark_pass.py#L41-L68), [deep TLS extraction](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/pipeline/tls_certs.py#L603-L636), [progress commit](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/database/repository.py#L1063-L1099), [IOC feed SQL/hydration](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/app/api/feed.py#L35-L115).

The existing extractor already streams TShark `-T fields`, enforces the packet limit using `-c`, and caps per-flow samples. Recommending a switch from XML/PyShark packet objects would misdescribe this code. Existing WAL/busy-timeout behavior, provider-level parallelism, caches, and input limits are useful foundations. Avoid simply raising worker counts: concurrent external tools can increase disk contention and RSS.

Preserve subtle semantics when optimizing: malformed JSON late in a Zeek log currently triggers whole-file ASCII fallback, so an early cutoff changes behavior unless mode/error handling is explicit. Flush coalesced phase updates on completion/failure and keep heartbeat gaps below the recovery threshold. The IOC feed already bulk-loads unique page-associated mappings, not all analyses; keyset pagination is an unmeasured scale candidate and requires a complete tie-breaker including IOC type. The previous-results enrichment deduplication primitive exists but is not passed by the reviewed batch call sites; persistent caching still operates.

## Validation and proposed measurement plan

Observed this research run:

1. AST-isolated execution of the current `_evidence_rows` helper with 101 synthetic IOCs returns 100 rows and omits a critical IOC placed at position 101. `_raw_flow_rows` with 251 synthetic flows returns 250 and omits the final flow. This confirms payload truncation, not a full browser reproduction or an absence from storage.
2. `node --test tests/*.test.mjs`: 23 passed, 1 failed because `dist/client/index.html` is absent in the unbuilt fresh clone. That packaging check needs built artifacts; the result does not establish a production defect.
3. The six dependency-free frontend test files excluding Sites packaging: 20/20 passed. The performance supervisor ran `PYTHONPATH=. pytest -q tests/test_pipeline_runner.py tests/test_batch.py tests/test_job_repository.py tests/test_osint.py tests/test_case_management.py`: **138 passed in 14.08 seconds**, exit 0. It used the pre-existing `/Library/Frameworks/Python.framework/Versions/3.13/bin/pytest`; the main thread's default Python interpreter lacked the dependencies. No dependencies were installed. These are focused functional checks, not a performance benchmark or the full Python suite.
4. At the reviewed commit, Python tests, coverage, lint and formatting ran on GitHub. The frontend build, Node UI tests and Zeek-dependent large-capture tests were outside that workflow. There is already a committed synthetic `tiny.pcap` and headless-runner coverage, so the application does not lack tests or all capture fixtures. [CI](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/.github/workflows/ci.yml), [synthetic fixture](https://github.com/ninedter/pcap-hunter/blob/f0035e9a48f4999af5b36b28271574976f8a802e/tests/fixtures/_make_tiny.py).

Create a redistributable known-answer corpus: benign polling, backups, noisy DNS, beacon jitter, high-volume exfiltration, truncated capture, IPv6, TLS/QUIC, overlapping/repeated batch inputs, and malformed PCAPNG. Include a deliberately late critical IOC and >250 flows. Pin tool/rule versions and independently label expected observations and limitations.

Benchmark synthetic/approved captures at 10 MB, 100 MB, and 1 GB (within configured limits), plus a five-capture batch. Record hardware, engine versions, profile, cold/warm cache, input packets/flows and effective limits. Measure time to first useful evidence, total runtime, each stage, peak process-tree RSS, disk I/O, subprocess launches, stored evidence size, provider requests, LLM tokens, bootstrap payload size, and p50/p95 evidence-query latency. Use repeated runs with comparable coverage; “fast” cannot mean silently analyzing less evidence.

Proposed engineering targets, to validate against a measured baseline: evidence queries <500 ms p95 on a published reference dataset/hardware; fast-triage initial results within a minute on a declared 100 MB fixture; no historical blob decoding during progress-only polling; no lost persisted queue item after restart; every reviewed claim resolves to existing evidence. These are targets, not current measured capabilities or promises.

## Adoption and release sequence

**First milestone: reliable investigation.** Complete queries/counts, explicit analysis activation, honest persistence/coverage, saved checklists, lightweight progress, and required frontend build/tests in CI. Deliver a clean-install walkthrough using a harmless included sample, a deterministic no-key demo, and a dependency/version health check. Independently verify saved-case reopening and missing-tool/provider behavior.

**Second milestone: large-capture workflow.** Instrument and publish reproducible benchmarks, trial staged triage/extraction reuse, add packet lineage/drill-down, and implement safe checkpoints/retry. Compare before/after results using identical coverage; prototype columnar evidence storage only if existing storage/query costs justify it.

**Third milestone: differentiated analyst value.** Pilot Suricata/Zeek imports, playbooks/baselines, modern encrypted-traffic metadata, and evidence-cited Q&A. Publish an extension contract and a small set of contributor tasks. Validate at least one existing-SOC workflow end to end before widening integration scope.

Recruit five to eight consenting SOC/DFIR users for first-run and repeat-investigation sessions. Ask capture sizes, hardware, offline constraints, existing tools, hardest verification step, and failure/retry experience. Measure first-analysis success, time to a defensible finding, evidence retrieval beyond display limits, and successful case reopening. Use opt-in feedback; do not collect packet data to measure adoption. Consider enabling Discussions and feature templates after choosing a maintainer support workflow.

The recommended first implementation batch is orders 1–4 plus CI/onboarding. Packet drill-down and reusable extraction make the strongest next feature release. Live capture, distributed infrastructure, and autonomous remediation are later options whose maintenance cost should be justified by actual users.
