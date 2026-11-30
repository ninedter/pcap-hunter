# Code review task (READ-ONLY) — p4-detectors

You are an independent reviewer for the PCAP Hunter roadmap. The orchestrator is hc terminal `t1v`.
Review branch `wt/p4-detectors` against its base `claude/review-roadmap` in the worktree
`/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p4-detectors` (run `git diff claude/review-roadmap...wt/p4-detectors` there; do not check out other branches).
The implementer's brief is `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p4-detectors/.agent-task.md` and its report is `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p4-detectors/.agent-report.md`.
Project rules: `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p4-detectors/AGENTS.md`. Plan: `docs/reviews/2026-11-30-multi-model-review.md`.

Rules: do NOT edit, commit, stash or reset anything in any worktree. You may run read-only commands and tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p4-detectors`). No sub-agents,
no docker.

Find real problems only, verified against the code:
1. Correctness bugs and behaviour regressions the diff introduces (trace callers; check every consumer of a
   changed return type/shape; edge cases: empty, None, malformed, platform differences macOS vs Linux container).
2. Requirements in the brief that are missing or only partly done.
3. Tests that don't prove what they claim (dict-shaped stand-ins where production passes dataclasses, mocks that
   bypass the changed code, assertions that would also pass on the old code).
4. Scope violations or edits that will conflict with the other packages listed in the brief.
Skip style nits that ruff doesn't flag.

Write findings to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p4-detectors.md` as a numbered list, most severe first. Each: severity (blocker/major/minor),
file:line, what is wrong, a concrete failure scenario, and the fix you recommend. End with a one-line verdict
(MERGE / MERGE AFTER FIXES / REWORK). Then `hc send t1v "REVIEWED p4-detectors: <verdict>, <n> findings, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p4-detectors.md"`.

Focus: detection correctness on production-shape Zeek JSON and TSV logs (field names/types exactly as Zeek 9 writes them, including unset "-" and set/vector fields), false-positive risk of each new signal and its correlation weight, privacy (Basic-auth password never stored — check every path incl. raw zeek tables persisted for display), tuning legitimacy (held-out cases designed before thresholds? any threshold fitted only to fixtures?), memory impact of loading http/notice/files logs at analysis size (rows cap), and the ioc_scorer deletion leaving no dangling import.
