# Code review task (READ-ONLY) — p1-egress

You are an independent reviewer for the PCAP Hunter roadmap. The orchestrator is hc terminal `t1v`.
Review branch `wt/p1-egress` against its base `claude/review-roadmap` in the worktree
`/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress` (run `git diff claude/review-roadmap...wt/p1-egress` there; do not check out other branches).
The implementer's brief is `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress/.agent-task.md` and its report is `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress/.agent-report.md`.
Project rules: `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress/AGENTS.md`. Plan: `docs/reviews/2026-11-30-multi-model-review.md`.

Rules: do NOT edit, commit, stash or reset anything in any worktree. You may run read-only commands and tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress`). No sub-agents,
no docker.

Find real problems only, verified against the code:
1. Correctness bugs and behaviour regressions the diff introduces (trace callers; check every consumer of a
   changed return type/shape; edge cases: empty, None, malformed, platform differences macOS vs Linux container).
2. Requirements in the brief that are missing or only partly done.
3. Tests that don't prove what they claim (dict-shaped stand-ins where production passes dataclasses, mocks that
   bypass the changed code, assertions that would also pass on the old code).
4. Scope violations or edits that will conflict with the other packages listed in the brief.
Skip style nits that ruff doesn't flag.

Write findings to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p1-egress-final.md` as a numbered list, most severe first. Each: severity (blocker/major/minor),
file:line, what is wrong, a concrete failure scenario, and the fix you recommend. End with a one-line verdict
(MERGE / MERGE AFTER FIXES / REWORK). Then `hc send t1v "REVIEWED p1-egress: <verdict>, <n> findings, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p1-egress-final.md"`.

This is the FINAL review before merge (a sibling already cross-reviewed it; its findings are in .agent-review.md and were addressed). Focus on: acceptance — an offline run makes zero DNS/HTTP calls (verify the test really traps every egress path incl. rDNS, OSINT, cloud LLM, subscription CLI); policy precedence when old clients send osint_enabled; the default offline policy for existing installs (does an upgrade silently disable OSINT/LLM users relied on? is that surfaced clearly in UI/warnings?); provenance receipts; defanging in React + PDF; Phase 0 interplay after merge. Two known failing tests (corpus ja3, runner saved-ja3) are out of scope.
