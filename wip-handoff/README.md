# WIP handoff: PCAP Hunter roadmap, phases 0–5 (snapshot 2026-11-30)

This folder holds the state of the herdr multi-agent roadmap run on the auriga-macmini machine, captured when the
run stopped. Nothing here is release-ready. Use it to set up the run again on another machine and finish it.

## Branches on GitHub

| Branch | What it is |
|---|---|
| `wip/roadmap-handoff` | The integration branch `claude/review-roadmap` (all merged phase 0–5 work, 85 commits never pushed before), plus one commit that adds this `wip-handoff/` folder. Start here. |
| `wip/roadmap-p3-fetests` | `wt/p3-fetests`: 17 commits not merged yet (Vitest, Playwright and axe UI tests, plus fixes for the 7 review findings). The report says the gate passed: 2449 passed, 1 skipped. It still needs a recheck, then a merge. |
| `wip/roadmap-p4-detectors` | `wt/p4-detectors` plus **uncommitted** edits (8 files, 19:57) that address the recheck findings. The recheck said **FIX AGAIN**: #2, #3, #5, #6, #9 and #10 were still open (see `worktrees/p4-detectors/.agent-recheck.md`). Nobody has reviewed or gated the WIP edits. |
| `wip/roadmap-p4-lineage` | `wt/p4-lineage`: 3 fix commits not merged yet, plus **uncommitted** edits (5 files, 20:05) for the review findings in `worktrees/p4-lineage/.agent-review.md`. It has no report covering this work yet. |
| `wip/roadmap-p5-ci` | `wt/p5-ci`: 2 commits not merged yet (native-cache pin). Phase 2 of the review waits for p3-fetests to merge. |
| `wip/roadmap-p5-svg` | `wt/p5-svg`: 1 fix commit not merged yet (pie colors and native linkage). Review findings are in `worktrees/p5-svg/.agent-review.md`. |
| `wip/roadmap-p5-perf` | `wt/p5-perf` (StageTimer, `capture_metrics["perf"]`). This snapshot is a **merge of `claude/review-roadmap` that was still in progress**. **`app/api/queue.py` still has conflict markers.** The roadmap side (p5-jobs) turned `queue.py` into a shim that re-exports `app.services.job_worker`. The p5-perf side still has the old 1.7k-line queue body. To resolve it, take the roadmap shim, move any p5-perf edits from the old body into `app/services/job_worker.py`, then run the gate again. |
| `wip/roadmap-p5-sec1b` | `wt/p5-sec1b`: Phase A checkpoint, **uncommitted** (job-container launcher extracted to `app/services/job_container.py`, `capture_job.py`, acceptance test). Phase B (queue dispatch through the network-none container, deadline partials, Docker acceptance) has not started. |
| `wip/roadmap-p5-tshark` | `wt/p5-tshark`: **uncommitted** (fused TLS and carve TShark pass in `app/pipeline/tshark_fused.py`, parity test, Zeek-first TLS test). The agent wrote no report. Check the bench detection digest before you trust it. |

Every `wip/roadmap-p*` commit was created from the worktree's files on disk. The local worktrees were left as they
were. Branches that are already fully merged into the integration branch (p2-c, p3-docs, p3-frontend,
p3-packaging, p4-llm, p4-registry, p5-bootstrap, p5-jobs, all p0, p1 and prep packages) were not pushed separately.

## What's left (from `orchestrator/STATE.md` and the worktree reports)

1. **Finish the in-flight packages:** p4-detectors (fix again, then recheck), p4-lineage (finish fixes, write the
   report, recheck), p3-fetests (recheck, then merge), p5-ci (finish review phase 2 after p3-fetests), p5-svg (fixes,
   then recheck), p5-perf (resolve the `queue.py` conflict, then gate), p5-tshark (report, bench digest parity, review),
   p5-sec1b (Phase B).
2. **Fixes still waiting on already-merged packages** (per STATE.md): p3-docs (third focused recheck), p4-llm
   (4 findings), p4-registry (6 findings; #1 and #2 were live defects on the branch).
3. **Phase 3 finishers, in order:** p3-rename (`prototype-friendly-ui/` → `web/`, brief in
   `orchestrator/task-p3-rename.md`), then p3-lint (staged Ruff expansion and mypy; run it last).
4. **Unassigned follow-ups:** `orchestrator/followups.md`, and the unguarded egress in Settings "Test Connection" and
   WHOIS/RDAP (STATE.md).
5. **Final gates:** `make verify`, frontend build, `test:ui` and `typecheck:ui`, the cold Docker gate, regenerate the
   host bench baseline on the new machine, update `docs/reviews/2026-11-30-implementation-status.md` and the local
   `AGENTS.md`.

Last integration gate (STATE.md): 2429 passed, 2 skipped, coverage 75.62%.

## Folder contents

- `orchestrator/`: the `.orchestrator/` bundle: `HANDOFF.md` (full orchestrator instructions and herdr/hc
  workflow), `STATE.md` (live state and merge log), `followups.md`, `preamble.md`, the review and recheck templates,
  every `task-*.md` brief, `reviews/`, and `scripts-orchestrator/`. `AGENTS.md` was left out on purpose because it
  stays local and untracked. Copy it from the old machine or regenerate it.
- `worktrees/<pkg>/`: every worktree's agent handoff files: `.agent-task.md` (brief), `.agent-report.md`,
  `.agent-review*.md` and `.agent-recheck*.md`. Logs, bench output and temp dirs were not copied.

## Resuming on a new machine

```sh
git fetch origin
git switch -c claude/review-roadmap origin/wip/roadmap-handoff
cp -r wip-handoff/orchestrator .orchestrator          # then re-exclude it: echo .orchestrator/ >> .git/info/exclude
for p in p3-fetests p4-detectors p4-lineage p5-ci p5-perf p5-sec1b p5-svg p5-tshark; do
  git worktree add ../pcap-hunter-wt/$p -b wt/$p origin/wip/roadmap-$p
  cp wip-handoff/worktrees/$p/.agent-*.md ../pcap-hunter-wt/$p/
done
```

The briefs, scripts and HANDOFF.md use absolute paths for `/Users/auriga-macmini/GitHub/ninedter/…` and the hc
address `t11`. Rewrite them for the new machine and orchestrator terminal, as HANDOFF.md describes for the previous
move. Remove `wip-handoff/` before merging anything toward `main`.
