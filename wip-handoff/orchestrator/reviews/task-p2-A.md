# Code review task (READ-ONLY) — p2-A

You are an independent reviewer for the PCAP Hunter roadmap. The orchestrator is hc terminal `t1v`.
Review branch `wt/p2-A` against its base `claude/review-roadmap` in the worktree
`/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A` (run `git diff claude/review-roadmap...wt/p2-A` there; do not check out other branches).
The implementer's brief is `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A/.agent-task.md` and its report is `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A/.agent-report.md`.
Project rules: `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A/AGENTS.md`. Plan: `docs/reviews/2026-11-30-multi-model-review.md`.

Rules: do NOT edit, commit, stash or reset anything in any worktree. You may run read-only commands and tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A`). No sub-agents,
no docker.

Find real problems only, verified against the code:
1. Correctness bugs and behaviour regressions the diff introduces (trace callers; check every consumer of a
   changed return type/shape; edge cases: empty, None, malformed, platform differences macOS vs Linux container).
2. Requirements in the brief that are missing or only partly done.
3. Tests that don't prove what they claim (dict-shaped stand-ins where production passes dataclasses, mocks that
   bypass the changed code, assertions that would also pass on the old code).
4. Scope violations or edits that will conflict with the other packages listed in the brief.
Skip style nits that ruff doesn't flag.

Write findings to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p2-A.md` as a numbered list, most severe first. Each: severity (blocker/major/minor),
file:line, what is wrong, a concrete failure scenario, and the fix you recommend. End with a one-line verdict
(MERGE / MERGE AFTER FIXES / REWORK). Then `hc send t1v "REVIEWED p2-A: <verdict>, <n> findings, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p2-A.md"`.

Context: Phase 2 package A (design: docs/reviews/2026-11-30-phase2-design.md §2, §3 row P2-A, §4 risks 1/3/4). ALREADY MERGED to integration to unblock others; findings become follow-up fixes. Top priority: migration safety on REAL existing user DBs — build DBs with the schema of older releases (git show older commits of app/database/repository.py / app/api/key_repository.py to recreate them, e.g. v3.1.0 tag or commit a0e4e4a), with data in every table, then open with the new code: integrity_check, row counts/IDs preserved, user_version, idempotent re-open, concurrent opens by two processes (UI+API), crash mid-migration (injected DDL failure) rollback, future version refused. Also blob codec compatibility (old raw/gzip rows, flat exceptions), evidence snapshot immutability/hash stability, facade + patch-target shims, and the layering allowlist.
