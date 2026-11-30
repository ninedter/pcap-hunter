# Re-review task (READ-ONLY) — p2-A fixes

Earlier review findings for branch `wt/p2-A` are in `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A/.agent-review.md`. The implementer says they are fixed
(see `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A/.agent-report.md` and `git -C "/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A" log --oneline claude/review-roadmap..wt/p2-A`).
For EACH finding: verify against the code (reproduce with the same probe where practical) whether it is fully fixed,
and whether the fix introduced a new problem. Also run the touched tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A`).
Do NOT edit, commit, stash or reset anything. No sub-agents, no docker.
Write a short result to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p2-A-recheck.md`: per finding FIXED / NOT FIXED (+why), any new issues (severity, file:line, scenario),
and a verdict MERGE / FIX AGAIN. Then `hc send t1v "RECHECKED p2-A: <verdict>, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p2-A-recheck.md"`.

Note: wt/p2-A was already merged once; review the NEW commits after the first merge (git -C "/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p2-A" log --oneline b0d1e7a..wt/p2-A) against the 5 findings. Priority: the 200k-flow save/reopen/list path and legacy large gzip rows; job-result lazy decode; key-only future-version refusal; two-process historical fixture tests. Also check the decoded-size safety still protects against decompression bombs from untrusted inputs (cache rows / agent result files).
