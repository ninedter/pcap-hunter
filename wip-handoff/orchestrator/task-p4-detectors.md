### Phase 4 — package "detectors": use data already collected + corpus-gated tuning (DET-2/3/4/6, DET-8 gates)

Read plan Phase 4 items 3–4 and `tests/corpus/README.md` (known-answer corpus + ratchet baseline, merged in prep).
Phase 2 (contracts/settings/finalization/UI contract) is being implemented concurrently by other agents; P2-A
(`app/contracts/*`, `app/database/*` stores/migrations) is already merged. Phase 4's Finding contract + Detector
registry is a LATER package — implement your detectors as plain functions with the same calling conventions as the
existing ones so they can be registered later.

1. **Zeek logs collected but never analysed:**
   - `notice.log`: surface Zeek notices as findings (severity mapping, de-dup), include in correlation signals.
   - `files.log`: extract file hashes (md5/sha1/sha256 when present) with their conn uids/hosts → IOC export
     (`app/utils/ioc_export.py`, STIX/CSV/JSON paths that already export hashes from carving).
   - `http.log` detector: IP-literal Host headers, rare/suspicious User-Agents (empty, scripting tools, very rare
     within the capture), periodic POSTs to the same URI (reuse beacon periodicity math), cleartext HTTP Basic auth.
   Find how the runner loads Zeek logs (`app/pipeline/runner.py`, `app/pipeline/zeek.py`) and how other analyzers are
   invoked; keep the runner edit minimal (P2-B owns `runner.py` this phase — add one call site per detector, clearly
   separated) and put detector code in new modules (e.g. `app/pipeline/http_analysis.py`, `app/pipeline/zeek_notice.py`,
   `app/pipeline/zeek_files.py`).
2. **Correlation:** feed `fast_flux` (from DNS analysis) and the new http/notice findings into
   `app/analysis/correlation.py` as signals with production-shape dataclasses (see AGENTS.md historical bugs).
   (JA3+JA3S pair signals are deferred until P2-C lands `derive_ja3_evidence`; don't edit `app/pipeline/ja3.py`.)
3. **Delete the dead `IOCScorer`** (`app/analysis/ioc_scorer.py` has no runtime callers — verify) and its tests;
   update docs/AGENTS references only where code-adjacent (not README — list it in your report).
4. **Corpus:** add known-answer cases for every new detector (benign + malicious) via `scripts/make_corpus.py`,
   extend the harness, regenerate fixtures, keep < 5 MB.
5. **Tuning, gated by the corpus:** the baseline shows beacon misses the low-and-slow case and flags benign
   telemetry/update polling (2 FP), fast-flux flags CDN rotation (1 FP), exfil flags an authorized backup (1 FP).
   Improve these with principled, documented changes (e.g. known-CDN/ASN-agnostic heuristics such as TTL/rotation
   patterns, jitter/periodicity scoring for long windows, destination prevalence) — every threshold change must be
   justified in a code comment and proven by the corpus (precision/recall must not regress for any detector; update
   `tests/corpus/baseline.json` deliberately with a README changelog entry). Don't hand-tune thresholds to the
   fixtures alone: add at least one held-out case per tuned detector that you design BEFORE changing thresholds.
6. Run `scripts/bench_pipeline.py --compare docs/benchmarks/2026-11-30-host-baseline.json` and report: the
   detection digest WILL change (new detectors) — document the old→new digest and why.

**You own:** new detector modules, `app/analysis/correlation.py` (signal intake), `app/utils/ioc_export.py`,
`app/utils/stix_export.py` (hash export only), `app/analysis/ioc_scorer.py` (delete), detector call sites in
`app/pipeline/runner.py` (minimal), `app/pipeline/{dns_analysis,beacon}.py` + `app/analysis/flow_analysis.py` (tuning),
`scripts/make_corpus.py`, `tests/corpus/**`, tests. **Do not edit:** `app/pipeline/ja3.py`, `app/services/*`,
`app/contracts/*`, `app/database/*`, `app/api/queue.py`, `app/web/*`, frontend, CI, requirements.
