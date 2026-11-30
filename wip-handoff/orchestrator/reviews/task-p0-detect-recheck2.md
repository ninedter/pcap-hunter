# Re-review task (READ-ONLY) — p0-detect fixes

Earlier review findings for branch `wt/p0-detect` are in `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p0-detect/.agent-review.md`. The implementer says they are fixed
(see `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p0-detect/.agent-report.md` and `git -C "/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p0-detect" log --oneline claude/review-roadmap..wt/p0-detect`).
For EACH finding: verify against the code (reproduce with the same probe where practical) whether it is fully fixed,
and whether the fix introduced a new problem. Also run the touched tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p0-detect`).
Do NOT edit, commit, stash or reset anything. No sub-agents, no docker.
Write a short result to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p0-detect-recheck2.md`: per finding FIXED / NOT FIXED (+why), any new issues (severity, file:line, scenario),
and a verdict MERGE / FIX AGAIN. Then `hc send t1v "RECHECKED p0-detect: <verdict>, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p0-detect-recheck2.md"`.

Focus: the items from the second recheck (B11 sparse legacy files + legacy Streamlit save, B6 shared-hash rule incl. 3b5074b1…, B3 short keys + 8-char minimum validation). Be pragmatic: flag only real, reproducible problems.
