# Re-review task (READ-ONLY) — __PKG__ fixes

Earlier review findings for branch `wt/__PKG__` are in `__WT__/.agent-review.md`. The implementer says they are fixed
(see `__WT__/.agent-report.md` and `git -C "__WT__" log --oneline claude/review-roadmap..wt/__PKG__`).
For EACH finding: verify against the code (reproduce with the same probe where practical) whether it is fully fixed,
and whether the fix introduced a new problem. Also run the touched tests
(`PYTHONPATH=. __ROOT__/.venv/bin/python -m pytest <files> -q -p no:cacheprovider` from `__WT__`).
Do NOT edit, commit, stash or reset anything. No sub-agents, no docker.
Write a short result to `__OUT__`: per finding FIXED / NOT FIXED (+why), any new issues (severity, file:line, scenario),
and a verdict MERGE / FIX AGAIN. Then `hc send t11 "RECHECKED __PKG__: <verdict>, see __OUT__"`.
