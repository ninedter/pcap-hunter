# Re-review task (READ-ONLY) — p0-pipeline fixes

Earlier review findings for branch `wt/p0-pipeline` are in `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p0-pipeline/.agent-review.md`. The implementer says they are fixed
(see `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p0-pipeline/.agent-report.md` and `git -C "/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p0-pipeline" log --oneline claude/review-roadmap..wt/p0-pipeline`).
For EACH finding: verify against the code (reproduce with the same probe where practical) whether it is fully fixed,
and whether the fix introduced a new problem. Also run the touched tests
(`PYTHONPATH=. /Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter-wt/p0-pipeline`).
Do NOT edit, commit, stash or reset anything. No sub-agents, no docker.
Write a short result to `/private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p0-pipeline-recheck2.md`: per finding FIXED / NOT FIXED (+why), any new issues (severity, file:line, scenario),
and a verdict MERGE / FIX AGAIN. Then `hc send t1v "RECHECKED p0-pipeline: <verdict>, see /private/tmp/claude-501/-Users-ninedter-Documents-Git-Related-GitHub-ninedter-pcap-hunter/ad1b1c54-ece0-4fe2-a43f-4e3818e86f80/scratchpad/reviews/p0-pipeline-recheck2.md"`.

Focus: the B15 redesign (per-PDF private Kaleido on a dedicated event-loop thread, bounded timeouts, Chrome teardown, charts-omitted fallback). Probe: hang at startup, hang mid-render, timed-out report followed by a normal one, two concurrent reports, Chrome processes left behind after a timeout (check with ps). Also confirm no remaining use of kaleido global sync server / private attributes.
