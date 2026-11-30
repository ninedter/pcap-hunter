
## Context — read this
Phases 0, 1 and 2 of the plan are merged on `claude/review-roadmap` (see `git log --oneline --first-parent -40`):
Phase 2 introduced `app/contracts/*` (versioned blobs, analysis/TLS/UI contracts), `app/services/{analysis,settings,paths}.py`
(`finalize_analysis`, `RunSettings.resolve`, `run_profile`, `DataPaths`), `app/database/{connection,migrations,*_store}.py`
(PRAGMA user_version migrations), `JobKind`, Pydantic UI response models + OpenAPI snapshot + generated `.d.ts` +
`npm run typecheck:ui`. Phase 4 prep added `tests/corpus/` (known-answer ratchet), Phase 5 prep `scripts/bench_pipeline.py`
(detection digest). Build on these; never re-create them. Other agents work concurrently on other packages of this
phase in sibling worktrees — respect the ownership lists. Before your final gate, merge the latest
`claude/review-roadmap` again.
