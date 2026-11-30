# p0-persist re-review

Verdict: **MERGE**.

1. **FIXED — workbench timeline (`app/web/state.py:760-796,927`).** Saved events now become numeric capture minutes, severity 0–4, and positive point sizes; the beacon-only path has an observed-time origin. The React chart consumes those fields. Canonical saved events remain unchanged for PDF use. Verified by code inspection and the persisted-event/workbench tests.
2. **FIXED — single-analysis correlations (`app/ui/cases_tab.py:230-269`).** Restore keeps nonempty saved correlations, including `flow_asymmetry` from a production-shaped outbound flow with session artifacts. Older empty rows recompute with detected asymmetry. Verified by both restore probes.
3. **FIXED — batch timeline isolation (`app/ui/cases_tab.py:164-180,328`).** Every batch restore replaces prior case events, sorts observed events chronologically with untimed events last, and caps the combined list at 50. The prior-case and empty-batch probes pass.
4. **FIXED — public-IP GeoIP bound (`app/api/routers/cases.py:62-85,148`).** Both cache identity and lookup use the same first 200 public IPs after filtering. The private-first test regenerates a stale PDF and looks up the expected addresses.

**New issues:** None found in the changed paths. The review did not run Docker or a browser, as directed.

**Tests:** `PYTHONPATH=. /Users/ninedter/Documents/Git\ Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest tests/test_web_state.py tests/api/test_queue.py tests/test_case_restore.py tests/api/test_cases.py -q -p no:cacheprovider` — **96 passed in 77.03s**. `git diff --check claude/review-roadmap..wt/p0-persist` passed; worktree clean.
