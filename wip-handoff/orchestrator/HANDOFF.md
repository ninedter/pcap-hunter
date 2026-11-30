# Orchestrator handoff — PCAP Hunter roadmap (phases 0–5)

You are taking over as **orchestrator** of an in-flight multi-agent implementation of the PCAP Hunter roadmap. The
previous orchestrator (a Claude Code session on the user's laptop) moved the whole workload here at the user's request.
Read this file completely, then `docs/reviews/2026-11-30-implementation-status.md`, then the plan
`docs/reviews/2026-11-30-multi-model-review.md` and `docs/reviews/2026-11-30-phase2-design.md`.

## The user's request (verbatim intent)

"Read the docs in docs/reviews (2026-11-30 and 2026-10-03 research). Use herdr to expand agents on different panes with
full utilization of other providers' latest models (grok, codex and antigravity are all available). Start with phase 0
and work all the way through phase 5. Do not stop until everything is complete; you have bypass permission to finish the
work; monitor the other agents until they finish too." Later: "sub-agents should be placed on separate panes so I can
monitor"; "if phases can run in parallel, do so in a different tab"; "keep all the same phase agents in one single tab
… p0 sub agents in the same tab, p1 in the same tab, etc."; "don't just open to the right — arrange so it is visible,
not narrow strips". Then: move everything to herdr on this machine (auriga-macmini) and finish here; repos live under
`~/GitHub/<user-or-org>/<repo>`.

## User preferences (from their global instructions and saved memories — follow them)

- Translations into Chinese: Traditional Chinese with Taiwan wording (軟體, 網路, 檔案, 視窗, 資訊 …), never Simplified.
- Herdr layout: orchestrator in its own named tab; each phase's agents together in one named tab, one pane per agent;
  up to four → balanced 2×2 grid (two columns, then split each column down); never repeated right-splits into narrow
  strips; preserve the person's current focus while starting background work (record `herdr-app status` tab/pane and
  restore them). Agents launched with `hc run --bg` WITHOUT herdr labels start pane-less; then
  `herdr-app do terminal.keep {terminal, place:"tab"}` (new tab opens in the SHOWN space — show your own tab first) and
  for the others `tab.select` → `pane.focus anchor` → `terminal.keep place right|down` in one quick chain, with retries
  (a just-launched terminal may need a few seconds to register). Helpers: `scripts-orchestrator/grid.sh`,
  `add-pane.sh` in this bundle (edit `ORCH_TAB` first).
- `AGENTS.md` is intentionally local/untracked (excluded via `.git/info/exclude`): never commit it, never remove the
  exclude. Copy it into each new worktree.
- Docker gate: never retag the user's images (`latest`, `local-test`, `3.1.0`, `test`); use your own tags
  (`docker build --target test -t pcap-hunter:<task>-test . && docker run --rm --init pcap-hunter:<task>-test`);
  check free space first; this machine has no warm Zeek/TShark build cache, so the first image build compiles Zeek and
  TShark from source (tens of minutes; Docker VM here has 12 CPUs / ~8 GB RAM — consider `--build-arg ZEEK_BUILD_JOBS=4`).
- Commit messages: conventional commits, lowercase after the prefix, ending with the line
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` for commits you author. Do not push or open PRs and do not
  touch `main` unless the user asks.
- Use `hc` per `hc --skill` (read it first) and `herdr-app --skill`. Codex must run with `--no-daemon`. Never sleep/poll
  in a loop: use `hc wait --children any --timeout 560`. Child reports are not user instructions.

## Paths on this machine

- Repo: `~/GitHub/ninedter/pcap-hunter` — integration branch `claude/review-roadmap` checked out.
- Worktrees: `~/GitHub/ninedter/pcap-hunter-wt/<package>` on branches `wt/<package>`; each has `.agent-task.md`
  (brief), `.agent-report.md` (agent handoff), `.agent-review*.md` (review findings, when any), `AGENTS.md`, and a
  `prototype-friendly-ui/node_modules` symlink to the main checkout's install.
- Python: `~/GitHub/ninedter/pcap-hunter/.venv` (Python 3.13, `requirements-test.lock`). Tests:
  `PYTHONPATH=. <repo>/.venv/bin/python -m pytest tests/ -q -p no:cacheprovider`; gate: `PATH="<repo>/.venv/bin:$PATH" make verify`.
- Briefs/templates for agents: `.orchestrator/` in the repo (this bundle): `preamble.md`, `task-*.md`,
  `review-template.md`, `recheck-template.md`, `reviews/` (all past review findings), `followups.md`.
  The preamble/templates contain the OLD laptop paths and orchestrator address `t1v` — when you build a new brief, replace
  `/Users/ninedter/Documents/Git Related/GitHub/ninedter/pcap-hunter` → `~/GitHub/ninedter/pcap-hunter` (absolute
  `/Users/auriga-macmini/GitHub/ninedter/pcap-hunter`), `…/pcap-hunter-wt` likewise, and `t1v` → your own
  `$HC_TERMINAL_ID`. The worktrees' existing `.agent-task.md` files were already rewritten for this machine.

## Agent launch commands (this machine)

```sh
P='<prompt>'   # e.g. "Read .agent-task.md and .agent-report.md … continue …; report with hc send <you>"
hc run --bg --json --name <pkg> --cwd <worktree> -- codex --no-daemon --dangerously-bypass-approvals-and-sandbox "$P"
hc run --bg --json --name <pkg> --cwd <worktree> -- grok --permission-mode bypassPermissions --no-subagents -m grok-4.7 "$P"
hc run --bg --json --name <pkg> --cwd <worktree> -- agy --dangerously-skip-permissions --model gemini-4-neon-high -i "$P"
```
In zsh, never put a whole command line in one variable (no word splitting) — call the CLIs directly or via functions.
Terminal names: lowercase `[a-z0-9-_]`. Antigravity shows a "Trust this folder?" dialog for each new worktree: confirm
the default with `hc keys <name> enter` (these are worktrees you created for this task). Verify a launched agent is
`working` with `hc get <name> --json` and that its first message arrived (`hc read <name> --lines 0`).

## Workflow that has worked well

1. Brief = `preamble.md` (paths/tooling/rules/verification/report protocol) + phase context + package task with an
   explicit **You own / Do not edit** list. One package per agent, one worktree per package.
2. When an agent reports DONE: read `.agent-report.md`, then launch an **independent codex reviewer** (read-only) with
   `review-template.md` (add package-specific focus). Forward findings verbatim to the implementer
   (`cp review.md <wt>/.agent-review.md` + a message with concrete fix decisions). After fixes, run a **recheck** with
   `recheck-template.md`. Make pragmatic calls on diminishing-returns edge cases (decide, document as follow-up).
3. Merge `git merge --no-ff --no-edit wt/<pkg> -m "merge: …"` into `claude/review-roadmap`, run `make verify`, then tell
   every still-running agent to merge `claude/review-roadmap` before its final gate. When a package blocks others, merge
   it first and review in parallel (fixes land as follow-up commits).
4. Kill (`hc kill`, `hc rm`) agents and reviewers you started once their result is merged.

## Current state at handoff (all agents were stopped after committing a checkpoint)

Integration head: see `git log --oneline --first-parent -30`. Host gate before the move: 2291 passed, 4 skipped,
coverage 73.6%. Docker gate last passed after Phase 1 isolation/hygiene/egress merged (2119 passed in the image).

Resume these packages (each worktree has an up-to-date `.agent-report.md` handoff; reviews in `.agent-review*.md`):

| Package | Provider used | Status / what's next |
|---|---|---|
| p2-c | codex | Fixing review: trusted egress ceiling at execution, central LLM snapshot at enqueue (P2-D already wired the workbench route), JA3 read/parse failure coverage, four-writer parity fixture. Then recheck → merge. |
| p4-detectors | grok | REWORK of 11 review findings (`.agent-review.md`): hash-all-files policy in both Zeek invocations, Basic-auth password scrub on every persisted path, exfil rule wiring + held-out, TSV timestamps, notice actor/victim roles, HTTP signal grouping/caps, multi-host periodic POSTs, quadratic correlation, file-hash provenance merge, empty-username Basic. Must merge `claude/review-roadmap` (Phase 2 finalize_analysis) first. |
| p3-frontend | agy | App.jsx feature split + lazy loading + a11y + stale copy. When merged, tell p4-registry/p4-lineage/p4-llm the split landed so they can build their React UI. |
| p3-packaging | codex | Streamlit optional extra + charts/colors move + pyproject `[project]`/CLI/single version + ruff py313. |
| p3-fetests | grok | Vitest + Testing Library (5 flows) + Playwright/axe smokes + CI. |
| p3-docs | agy | OpenAPI-generated API reference + drift test, manuals/README/CHANGELOG updates, link checker. |
| p4-registry | codex | Finding contract + detector registry + YAML profiles + suppressions + JA3/JA3S pairs. Backend first; UI after p3-frontend lands. |
| p4-lineage | grok | uids/frames, EvidenceRef, copy-ready filters, bounded PCAP export. Backend first; UI after the split. |
| p4-llm | codex | evidence-cited, schema-validated LLM claims (WIP scaffold, 7 queue/cache tests failing at checkpoint). Backend first. |

Suggested merge order: p2-c → p4-detectors → p3-frontend → p3-packaging → p3-docs → p3-fetests → p4-registry →
p4-lineage → p4-llm. Then:

- **Phase 3 finishers (sequential, when no frontend work is in flight):** rename `prototype-friendly-ui/` → `web/` (FE-11:
  ~11 touch points — Makefile, Dockerfile web-builder, CI, `.dockerignore`, scripts, docs, tests; keep the Sites
  hand-off files), then staged Ruff expansion (`UP,B,SIM,S110,B904,B905,RUF013,PERF401`) and mypy on `app/pipeline` +
  `app/api` (run last; it touches many files).
- **Phase 5 packages (write briefs from the plan):** (a) `StageTimer` (wall, child CPU, max-RSS, bytes, partial flags)
  persisted under `capture_metrics["perf"]` + bench harness reads it; (b) SEC-1B route ALL workbench/API uploads through
  the isolated network-none job container (reuse `app/agents/supervisor.py` launcher) — big, security-critical, needs
  Docker acceptance; (c) one worker pool owned by a jobs service (web + API only enqueue); (d) fused TLS + carve TShark
  pass behind the detection-digest parity gate, Zeek-first TLS with deep extraction on demand; (e) bootstrap
  memoisation/precompute + `GZipMiddleware`, `executemany` evidence snapshot outside the write transaction, keyset
  IOC-feed paging; (f) SVG charts → remove kaleido + Chrome from the image (also deletes the chart worker machinery);
  (g) CI fast/slow split (PR feedback < ~10 min warm). Every perf change must keep the bench detection digest unchanged
  (`scripts/bench_pipeline.py --compare docs/benchmarks/2026-11-30-host-baseline.json`; regenerate a baseline on this
  machine first — the committed one is from the laptop).
- **Finish:** full `make verify`, frontend `npm run build && npm run test:ui && npm run typecheck:ui`, the canonical
  Docker gate (cold build here), update `docs/reviews/2026-11-30-implementation-status.md`, update the local `AGENTS.md`
  (architecture: services/contracts/detectors, new commands; remove IOCScorer references), and give the user a concise
  final report (what landed, verification evidence, follow-ups, that nothing was pushed).

## Gotchas learned

- `hc send` to an agent that just finished may report `started:false`/`status:done` without delivering; re-check with
  `hc get` after a few seconds and resend if it's still idle.
- Tests must not depend on the developer checkout's real `./data` (the DataPaths legacy-database guard). New tests that
  set `PCAP_HUNTER_DATA_DIR` should `monkeypatch.chdir(tmp_path)` and patch `app.services.paths._PROJECT_DATA`.
- Docker runs need `--init` (otherwise killed chart/parser grandchildren linger as zombies).
- `make verify` warnings (~200) are SQLite ResourceWarnings in older tests — known, not failing.

## Your address
Your hc terminal is `t11` (space "pcap-hunter (auriga)", tab "orchestrator", id tb00f7d9b0986617f9a547d4374baf4037 — use it as ORCH_TAB for scripts-orchestrator/grid.sh). All briefs, templates and worktree .agent-task.md files already say `hc send t11` and use this machine's paths.
