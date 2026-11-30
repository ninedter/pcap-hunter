# Code review task (READ-ONLY) — p1-isolation

You are an independent reviewer for the PCAP Hunter roadmap. The orchestrator is hc terminal `t1v`.
Review branch `wt/p1-isolation` against its base `claude/review-roadmap` in the worktree
`/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-isolation` (run `git diff claude/review-roadmap...wt/p1-isolation` there; do not check out other branches).
The implementer's brief is `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-isolation/.agent-task.md` and its report is `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-isolation/.agent-report.md`.
Project rules: `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-isolation/AGENTS.md`. Plan: `docs/reviews/2026-11-30-multi-model-review.md`.

Rules: do NOT edit, commit, stash or reset anything in any worktree. You may run read-only commands and tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-isolation`). No sub-agents,
no docker.

Find real problems only, verified against the code:
1. Correctness bugs and behaviour regressions the diff introduces (trace callers; check every consumer of a
   changed return type/shape; edge cases: empty, None, malformed, platform differences macOS vs Linux container).
2. Requirements in the brief that are missing or only partly done.
3. Tests that don't prove what they claim (dict-shaped stand-ins where production passes dataclasses, mocks that
   bypass the changed code, assertions that would also pass on the old code).
4. Scope violations or edits that will conflict with the other packages listed in the brief.
Skip style nits that ruff doesn't flag.

Write findings to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p1-isolation-final.md` as a numbered list, most severe first. Each: severity (blocker/major/minor),
file:line, what is wrong, a concrete failure scenario, and the fix you recommend. End with a one-line verdict
(MERGE / MERGE AFTER FIXES / REWORK). Then `hc send t1v "REVIEWED p1-isolation: <verdict>, <n> findings, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p1-isolation-final.md"`.

This is the FINAL review before merge (a sibling already cross-reviewed it; findings in .agent-review.md were addressed). Focus: the env allowlist really excludes every secret (PCAP_HUNTER_*, *_KEY, *_TOKEN, cloud creds) while keeping what Zeek/TShark need IN THE IMAGE (check Dockerfile ENV, docker/verify_runtime.py, zeek plugin/script paths, wireshark config dirs); rlimit launcher correctness on Linux vs macOS (RLIMIT_AS on macOS), exec semantics and exit codes/timeouts preserved, stdout streaming unchanged for pyshark_pass/carve; key-volume migration safety for EXISTING installs (no key regeneration while an old key exists; atomic copy; ownership uid 1000 on a named volume; compose + Dockerfile agree); SEC-6 settings rejection vs the React settings save path. Two known failing tests (corpus ja3, runner saved-ja3) are out of scope.
