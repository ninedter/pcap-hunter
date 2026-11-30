### Phase 3 — package "legacy retirement + packaging" (ARCH-9/STRAT-3, STRAT-5, DX-8)

1. Move `app/ui/charts.py` and `app/ui/colors.py` into `app/reports/` (keep thin re-export shims in `app/ui/` for the
   legacy UI and test patch targets); `app/reports/*` must no longer import `app.ui` — remove that edge from
   `tests/test_layering.py`'s allowlist.
2. Streamlit becomes an optional `legacy` extra OUTSIDE the runtime lock and image: split it (and its exclusive transitive
   deps) out of `requirements-runtime.txt` into a new `requirements-legacy.txt`; the test lock must still include it so
   legacy tests keep running in CI; regenerate locks with `make lock` (uv at /Users/ninedter/.local/bin/uv) and make
   `make lock-check` cover the new file; the runtime image must not contain streamlit (adjust `docker/verify_runtime.py`
   / acceptance checks if they reference it); `make run` keeps working on a dev install (document
   `pip install -r requirements-legacy.txt` / `pip install .[legacy]`). Report the packages that left `requirements.lock`.
3. `pyproject.toml` `[project]`: name, single-source version (one place, e.g. `app/__init__.py:__version__` read
   dynamically; find every other copy of the version string — README badge, CHANGELOG, Dockerfile labels, frontend
   package.json, `app/web`/`app/api` version endpoints — and make them derive from or be checked against the single
   source with a test), dependencies referencing the runtime requirements, optional-dependencies `legacy`/`dev`, console
   scripts `pcap-hunter = app.cli:main` with subcommands `web`, `api`, `agent-supervisor`, `analyze <pcap>` (headless
   `run_pipeline`, offline by default, JSON output), pytest `pythonpath = ["."]` so `PYTHONPATH=.` is no longer needed
   (keep Makefile working either way), ruff `target-version = "py313"` (fix only what that change flags).
4. Tests for the CLI (argument parsing; `analyze` on `tests/fixtures/tiny.pcap` when tshark present), version
   single-source test, layering test update.
**You own:** `app/reports/{charts,colors}.py` (new), `app/ui/{charts,colors}.py` (shims), `app/cli.py` (new),
`app/__init__.py`, `pyproject.toml`, `requirements-*.txt`, `requirements*.lock`, `Makefile`, `Dockerfile` (runtime/test
stages only, no early native stages), `docker/verify_runtime.py`, `tests/acceptance/*`, `tests/test_layering.py`, new tests.
**Do not edit:** `prototype-friendly-ui/**`, `docs/**` and README (report doc follow-ups), `.github/workflows/*` except
the minimum to keep CI installing the right lock files.
