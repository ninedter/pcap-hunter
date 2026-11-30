# Re-review task (READ-ONLY) — p2-b fixes

Earlier review findings for branch `wt/p2-b` are in `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-b/.agent-review.md`. The implementer says they are fixed
(see `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-b/.agent-report.md` and `git -C "/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-b" log --oneline claude/review-roadmap..wt/p2-b`).
For EACH finding: verify against the code (reproduce with the same probe where practical) whether it is fully fixed,
and whether the fix introduced a new problem. Also run the touched tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-b`).
Do NOT edit, commit, stash or reset anything. No sub-agents, no docker.
Write a short result to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p2-b-recheck.md`: per finding FIXED / NOT FIXED (+why), any new issues (severity, file:line, scenario),
and a verdict MERGE / FIX AGAIN. Then `hc send t1v "RECHECKED p2-b: <verdict>, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p2-b-recheck.md"`.

Scope: findings 1, 2, 4 (producer side), 6, 7 were P2-B's to fix; 3, 5 and the worker side of 4 belong to P2-C — mark those OUT OF SCOPE, not NOT FIXED. Be quick and pragmatic: this blocks two other packages.
