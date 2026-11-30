# Orchestrator live state (auriga-macmini session, t11)

Tabs in space "pcap-hunter (auriga)": orchestrator tb00f7d9b0986617f9a547d4374baf4037,
phase 2 tbf308b1ae8a1725f61b61ca7f6d89764b, phase 3 tb12d95079c4eb8ca058eca59b8180b38f,
phase 4 tbb25ab38201020c72c0ee1ceb4bf2395c, reviews tb2535f33edb200d7a1edc1d1f95d1232c
(a tab disappears when its last terminal is killed — re-check `herdr-app ls` before placing a pane).

CLI absolute paths (hc's PATH lacks them): codex /Users/auriga-macmini/.openclaw-node/bin/codex,
grok /Users/auriga-macmini/.grok/bin/grok, agy /Users/auriga-macmini/.local/bin/agy.

Agents: p2-c t16 codex | p3-frontend t15 agy | p3-packaging t18 codex | p3-fetests t19 grok |
p3-docs t1b agy | p4-detectors t17 grok | p4-registry t1c codex | p4-lineage t1d grok | p4-llm t1f codex.

Full-suite gate: TWO concurrent slots (12 CPUs). Agents must GATE-REQUEST and wait for GATE-OK.
Chart-worker timeouts under contention are flakes — re-run tests/test_chart_rendering.py alone.

## Merge log (claude/review-roadmap) — first-parent, newest first
55b5b0e merge: phase 3 docs review fixes — credential-to-route contract, upgrade notice keys, agent upload spooling, unqualified claims
a6cbcfa test(analysis): guard whichever legacy synthesis entry point main.py calls
b714ebb merge: p5-svg
9fa1206 merge: p5-ci
0a9fd47 merge: p4-registry
b432173 merge: p4-llm
1008f4b merge: p2-c
4f0919a merge: phase 4 detectors — notice/files/http detectors, correlation signals, iocscorer removal and corpus tuning
fd00201 merge: phase 4 evidence lineage — zeek uids, frame ranges, evidenceref, copy-ready filters and bounded pcap export
06283ef merge: phase 3 frontend review fixes — retention copy, lazy-chunk error boundaries, tab panel semantics, fresh-build bundle check
88b1375 merge: phase 3 docs — openapi-generated api reference, link checker, manual and changelog refresh
b9aff79 merge: phase 3 packaging — streamlit as an optional extra, charts/colors to app.reports, pyproject project metadata and cli
6e30c65 merge: phase 4 llm — schema-validated, evidence-cited claims
6e39374 merge: phase 3 frontend — app.jsx feature split, lazy-loaded dashboard and charts, a11y and stale copy fixes
181c198 docs: add roadmap implementation status
19fdf41 merge: phase 2 package A follow-ups — large blobs, lazy job results, schema profiles, cache bounds
7ce1fa4 test: isolate data-root tests from a developer checkout's real data directory
4db593b merge: phase 2 package D — typed UI wire contract, OpenAPI snapshot and generated client types
6eb9c35 merge: phase 2 package C — single finalize_analysis, persisted JA3 evidence, job kinds
59d09c3 merge: profile effective provider endpoints in run settings

Integration gate after the latest merge: 2429 passed, 2 skipped, coverage 75.62%, suite 2:45
(down from ~3:40 since p5-svg removed the chart subprocess).

## Status
Merged and reviewed clean: p3-frontend (+fixes, recheck MERGE), p3-packaging (recheck MERGE), p2-c (recheck MERGE).
Merged, fixes in flight: p3-docs (3rd focused recheck running), p4-llm (4 findings sent), p4-lineage (14 findings sent),
p4-detectors (6 recheck findings sent), p4-registry (6 findings sent; #1 and #2 are LIVE defects on the branch),
p5-svg (review running), p5-ci (review running; phase 2 waits on p3-fetests).
Not merged: p3-fetests (7 review findings being fixed).
Phase 5 in flight: p5-perf, p5-jobs (dedicated jobs process approved with 5 conditions), p5-tshark, p5-bootstrap.

## Orchestrator-authored fix on the integration branch
a6cbcfa test(analysis): guard whichever legacy synthesis entry point main.py calls — p4-llm replaced the direct
synthesize_report call with a dispatching synthesize_session_report that still passes the ceiling, leaving p2-c's
AST guard matching nothing.

## Follow-ups recorded (not assigned)
- Settings "Test Connection" / "Test Providers" (app/ui/config_ui.py:436,:529) and the WHOIS/RDAP button
  (app/ui/layout.py:420) make operator-initiated requests without the trusted egress ceiling. Not capture-analysis
  stages, so out of p2-c scope, but they are the remaining unguarded egress.

## Not yet started
Phase 5: p5-sec1b (sequenced AFTER p5-jobs — both own app/api/queue.py; p5-jobs is leaving a swappable execution seam).
Phase 3 finishers: p3-rename (web/ rename, assign to p3-frontend once all frontend work lands), p3-lint (run LAST).
Final gates: cold Docker gate, regenerate the host benchmark baseline on this machine, update
docs/reviews/2026-11-30-implementation-status.md and AGENTS.md.
