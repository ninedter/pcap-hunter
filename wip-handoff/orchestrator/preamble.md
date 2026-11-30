# Orchestrated task — shared rules (read fully before starting)

You are one of several coding agents implementing the PCAP Hunter improvement roadmap in parallel.
The orchestrator (a Claude session, hc address `t11`) reviews and merges your branch.

## Where you work
- Your git worktree is your current directory: `__WT__` on branch `__BRANCH__`,
  created from the integration branch `claude/review-roadmap`.
- Edit files ONLY inside this worktree. Never touch the main checkout
  (`/Users/auriga-macmini/GitHub/ninedter/pcap-hunter`), other worktrees in `/Users/auriga-macmini/GitHub/ninedter/pcap-hunter-wt/`, or other branches.
- Read `AGENTS.md` (project rules, testing discipline, historical bug patterns) and the plan
  `docs/reviews/2026-11-30-multi-model-review.md` (+ companion `docs/reviews/2026-10-03-improvement-research.md`).
  File:line references in the plan were exact at an older commit; re-locate each one by symbol.

## Tooling (host)
- Python: `PYTHONPATH=. /Users/auriga-macmini/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest ...` (Python 3.13, all deps installed).
  Do NOT pip install into that venv. If you truly need a new dependency, stop and report.
- Ruff: `/Users/auriga-macmini/GitHub/ninedter/pcap-hunter/.venv/bin/ruff` (0.15.x, matches the lock).
- Frontend (only if your scope includes it): `prototype-friendly-ui/node_modules` is a symlink to the main
  checkout's install; run `npm run build:web` / `npm run test:ui` from `prototype-friendly-ui/`.
  Do not run `npm install`/`npm ci` unless your brief says so.
- Do NOT run docker builds or `make docker-*` (the Docker VM disk is tight; the orchestrator runs the Docker gate).
- Baseline before your work: full suite = 1842 passed, 1 skipped (~4 min).

## How to work
- Stay strictly inside your scope (below). Other agents are editing other files concurrently; the "do not edit"
  list names files they own. If you must make a tiny unavoidable edit in a file you don't own, keep it minimal
  and call it out in your report.
- TDD: for every bug, first write a regression test that fails on the current code, then fix it. Use
  production-shape test data (real dataclasses / verbatim tool output), as AGENTS.md requires.
- Keep changes focused; no drive-by refactors, no renames outside scope. Follow the repo style
  (ruff, line length 120, Google docstrings, absolute imports, logging not print).
- Don't start sub-agents or other agent CLIs. Don't use `hc` except to report to the orchestrator.

## Before you finish (all must pass)
1. `/Users/auriga-macmini/GitHub/ninedter/pcap-hunter/.venv/bin/ruff format .` then `/Users/auriga-macmini/GitHub/ninedter/pcap-hunter/.venv/bin/ruff format --check .` and `/Users/auriga-macmini/GitHub/ninedter/pcap-hunter/.venv/bin/ruff check .`
2. Full suite: `PYTHONPATH=. /Users/auriga-macmini/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest tests/ -q -p no:cacheprovider`
3. Commit on your branch with conventional-commit messages (lowercase after the prefix, e.g.
   `fix(agents): persist beacon records for broker-submitted analyses`). Several small logical commits are fine.
   NEVER commit `AGENTS.md` or `.agent-*` files. Never push. Never rebase/reset other branches.
4. Write `.agent-report.md` in the worktree root: each item → what you changed (files), the tests you added,
   verification results (paste the final pytest summary line), and anything deferred, risky or uncertain.
5. Report: `hc send t11 "DONE __NAME__: report at __WT__/.agent-report.md"`.
   If you are blocked on a decision or something outside your scope: `hc send t11 "STUCK __NAME__: <question>"`
   and wait for the reply. Do not stop silently.

## Your task
