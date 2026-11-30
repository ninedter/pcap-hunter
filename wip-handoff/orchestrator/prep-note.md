
## Parallel work — read this
Phases 0 and 1 are being implemented right now by other agents in sibling worktrees (`pcap-hunter-wt/p0-*`, `p1-*`);
Phase 2 (services/contracts/repository split, design in `docs/reviews/2026-11-30-phase2-design.md`) follows. Your
package is "prep" work from a later phase that must NOT collide with them: **create new files only**, unless your
brief names a specific existing file you may touch. Do not edit `README.md`, `docs/API.md`, `app/**`, the Makefile,
`ci.yml`, requirements or lock files unless your brief explicitly allows it — put anything that belongs there in your
report as a follow-up for the orchestrator. Before final verification, merge the latest integration branch
(`git merge --no-edit claude/review-roadmap`) and rerun your checks.
