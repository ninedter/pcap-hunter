
## Parallel phases — read this
Phase 0 (bugs B1–B17) is being implemented RIGHT NOW by four other agents in sibling worktrees:
`p0-persist` (B1 beacon records, B2 persisted correlations/timeline, B4 upload cleanup, strict blob encoder —
`app/agents/spool.py`, `app/database/*`, `app/api/routers/cases.py`, `app/reports/pdf_generator.py`, persistence part
of `app/api/queue.py`), `p0-detect` (B3 OSINT secret redaction helper in `app/pipeline/osint.py`, B6 JA3, B10 IPv6
correlation, B11 explicit-vs-default config keys in `app/utils/config_manager.py` + LLM env resolution in
`app/api/queue.py`, B12 `public_config`), `p0-pipeline` (B7 TLS/carve timeouts, B14 carve hex, B15 kaleido, B16 mp
start method, B8 worker count — `tls_certs.py`, `carve.py`, `chart_images.py`, `app/api/settings.py`, pool section of
`app/api/queue.py`), `p0-infra` (B5 pruning, B9 TMPDIR + server-served upload limits, B13 CI, B17 deps/locks, layering
test — compose, README, CI, Makefile, requirements, `uploads.js`).
- Avoid editing the regions those agents own unless your brief requires it; keep any overlap minimal.
- The orchestrator merges accepted Phase 0 work into `claude/review-roadmap`. BEFORE your final verification, run
  `git fetch . 2>/dev/null; git merge --no-edit claude/review-roadmap`, resolve conflicts keeping both sides' intent,
  then run the full checks. Check `git log --oneline claude/review-roadmap` to see what has landed.
- If something you depend on from Phase 0 has not landed yet when the rest of your work is done, send
  `hc send t1v "WAITING <name>: <what>"` and wait; the orchestrator will tell you when to merge.
