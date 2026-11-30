# Code review task (READ-ONLY) — __PKG__

You are an independent reviewer for the PCAP Hunter roadmap. The orchestrator is hc terminal `t11`.
Review branch `wt/__PKG__` against its base `claude/review-roadmap` in the worktree
`__WT__` (run `git diff claude/review-roadmap...wt/__PKG__` there; do not check out other branches).
The implementer's brief is `__WT__/.agent-task.md` and its report is `__WT__/.agent-report.md`.
Project rules: `__WT__/AGENTS.md`. Plan: `docs/reviews/2026-11-30-multi-model-review.md`.

Rules: do NOT edit, commit, stash or reset anything in any worktree. You may run read-only commands and tests
(`PYTHONPATH=. __ROOT__/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `__WT__`). No sub-agents,
no docker.

Find real problems only, verified against the code:
1. Correctness bugs and behaviour regressions the diff introduces (trace callers; check every consumer of a
   changed return type/shape; edge cases: empty, None, malformed, platform differences macOS vs Linux container).
2. Requirements in the brief that are missing or only partly done.
3. Tests that don't prove what they claim (dict-shaped stand-ins where production passes dataclasses, mocks that
   bypass the changed code, assertions that would also pass on the old code).
4. Scope violations or edits that will conflict with the other packages listed in the brief.
Skip style nits that ruff doesn't flag.

Write findings to `__OUT__` as a numbered list, most severe first. Each: severity (blocker/major/minor),
file:line, what is wrong, a concrete failure scenario, and the fix you recommend. End with a one-line verdict
(MERGE / MERGE AFTER FIXES / REWORK). Then `hc send t11 "REVIEWED __PKG__: <verdict>, <n> findings, see __OUT__"`.
