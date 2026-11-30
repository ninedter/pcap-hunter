# Re-review task (READ-ONLY) — p1-egress fixes

Earlier review findings for branch `wt/p1-egress` are in `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress/.agent-review-final.md`. The implementer says they are fixed
(see `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress/.agent-report.md` and `git -C "/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress" log --oneline claude/review-roadmap..wt/p1-egress`).
For EACH finding: verify against the code (reproduce with the same probe where practical) whether it is fully fixed,
and whether the fix introduced a new problem. Also run the touched tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p1-egress`).
Do NOT edit, commit, stash or reset anything. No sub-agents, no docker.
Write a short result to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p1-egress-recheck.md`: per finding FIXED / NOT FIXED (+why), any new issues (severity, file:line, scenario),
and a verdict MERGE / FIX AGAIN. Then `hc send t1v "RECHECKED p1-egress: <verdict>, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p1-egress-recheck.md"`.
