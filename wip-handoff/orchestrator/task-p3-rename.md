### Phase 3 finisher — package "web rename" (FE-11)

Rename the frontend folder `prototype-friendly-ui/` → `web/` across the whole repo. This is a mechanical but
wide-reaching change: it must be complete and leave every build, test and image path working.

1. `git mv prototype-friendly-ui web`. Keep the Sites hand-off files (`worker/`, `dist/server`, `.openai/`) in place
   inside the renamed folder — do not delete them.
2. Update every reference. Find them all first with
   `git grep -n "prototype-friendly-ui"` and fix each; the known touch points are: `Makefile`, `Dockerfile`
   (web-builder stage), `.dockerignore`, `docker-compose.yml`, `.github/workflows/*.yml`, `scripts/*`,
   `app/api/app.py` / `app/web/*` static-mount paths, `pyproject.toml`, `tests/*` that assert on the path, and the
   docs under `docs/` (including `docs/zh-TW/`). Finish with a repo-wide grep that returns nothing outside
   `docs/reviews/` historical review text and the CHANGELOG history (leave those historical mentions alone).
3. The `node_modules` symlink in each worktree points at the OLD folder name in the main checkout — do not try to
   repair other worktrees; just make sure `web/node_modules` resolves inside yours (recreate the symlink if needed)
   and say so in your report.
4. Add or update a test that asserts the frontend build output path the API serves actually exists under the new name,
   so a future half-rename fails loudly.

**You own:** the folder rename and every reference to it. **Do not edit:** anything else — no behaviour changes, no
refactors, no dependency bumps. If a file needs a real change beyond the path, stop and report.

Acceptance: `git grep -n "prototype-friendly-ui"` clean (apart from historical docs), `npm run build && npm run
test:ui && npm run typecheck:ui` from `web/`, full pytest, ruff.
