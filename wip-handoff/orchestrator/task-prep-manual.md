### Phase 3 prep — v3 workbench user manual (EN + zh-TW)

The plan's Phase 3 calls for "v3 workbench user manual (the en/zh-TW manuals still describe Streamlit)". Write it.
- Read the React workbench (`prototype-friendly-ui/src/**`, especially `App.jsx`, `workbench.js`, `progress.js`,
  `uploads.js`), the backend it talks to (`app/web/app.py`, `app/web/state.py`), `docs/AGENT_USAGE.md`, `docs/API.md`,
  the current README, and the legacy manuals under `docs/en/` and `docs/zh-TW/` (structure, tone, images).
- Create `docs/en/workbench-manual.md` and `docs/zh-TW/workbench-manual.md` (Traditional Chinese, Taiwan wording:
  軟體/網路/檔案/視窗/資訊 etc., never Simplified or Mainland terms). Cover: install/run paths (Docker `make docker-up`
  is canonical; host dev `make run-web`), first run with the bundled sample capture, uploading captures and limits,
  run setup and profiles, the pipeline stages and what each produces, dashboard, evidence/IOC inventory and exports,
  ATT&CK view and dispositions/notes, cases (open/reopen/delete, what's retained), PDF reports, LLM setup (LM Studio,
  OpenAI/Anthropic keys, subscription CLI auth via the host bridge), OSINT providers and keys, agents/MCP access,
  API keys tab, troubleshooting (missing tshark/zeek, disk space, LLM unreachable). Describe only behaviour you can
  see in the current code; where Phase 1 is about to change something (egress policy offline/intel-only/full with
  offline default, optional UI launch token, streaming uploads, job deadlines, retention TTLs), add a clearly marked
  short note "(changing in this release — see CHANGELOG)" rather than guessing details.
- Reuse existing images in `docs/images/` only where they still match the v3 UI; don't invent screenshots.
- Add a one-line banner at the top of each legacy Streamlit manual pointing to the new manual (you may edit those
  legacy manual files for that banner only).
- Verification: all relative links resolve (write a tiny link checker run — don't commit it unless it's useful as
  `scripts/check_doc_links.py` with a test); headings consistent between EN and zh-TW.
