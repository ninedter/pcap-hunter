# P2-B recheck — wt/p2-b at 32be478

Verdict: **FIX AGAIN** (finding 4 producer side remains incomplete). Read-only review; no repository edits, commit, stash, reset, or Docker run.

1. **FIXED (P2-B producer side).** `DataPaths.resolve()` now defaults to `cwd/data` and respects `PCAP_HUNTER_DATA_DIR`; API upload, API GC, runner, and compatibility aliases use the selected root. The different-cwd/custom-root API submission and GC tests pass. Case deletion, workbench upload/from-path, and cache callers remain assigned to P2-C/P2-D/P2-A as documented in the handoff; this is not end-to-end root cutover acceptance.
2. **FIXED.** The token path keeps its final component unresolved. `ensure_token()` rejects symlinks, opens with `O_NOFOLLOW`, verifies a regular file, and enforces mode 0600. The actual bridge entry-point tests pass for both default and environment-override symlinks without changing the target.
3. **OUT OF SCOPE (P2-C).** Worker `osint_top_n=0` handling.
4. **NOT FIXED (P2-B producer side); worker side OUT OF SCOPE (P2-C).** Explicit same-host `/v1/tenant-a` versus `/v1/tenant-b` now yields different snapshots and profile hashes. However, when the saved OpenAI base URL is explicitly blank, `RunSettings.resolve()` leaves `llm.endpoint` blank, while the OpenAI SDK uses `OPENAI_BASE_URL`. Direct probe with `cfg_openai_base_url=""` and `OPENAI_BASE_URL=https://proxy.example/v1/tenant-a` versus `/v1/tenant-b` produced two different actual SDK destinations but identical `_llm_endpoint_identity=None` and identical `run_profile.profile_sha256=7f5117fa...`. Capture the effective fallback destination in the producer identity/profile and test the blank saved URL with different deployment defaults. The worker's snapshot consumption/recheck remains P2-C's responsibility.
5. **OUT OF SCOPE (P2-C).** Broker-trusted agent provenance.
6. **FIXED.** Negative `pyshark_packet_limit` goes through `resolve_packet_limit()` and normalizes to zero; the API form test submits `-1` and receives 202 with queued limit zero.
7. **FIXED.** Runner honors patched `C.ZEEK_DIR` and `C.CARVE_DIR` while using the dynamic root for unpatched aliases. The added test checks actual stage arguments, and the three original affected test modules pass.

**New issue exposed by the fix:** Major, `app/services/settings.py:249,365,408` — the blank saved OpenAI URL makes the destination identity and profile hash insensitive to `OPENAI_BASE_URL`, as in finding 4 above. No other new issue found in this scoped pass.

**Verification:** `PYTHONPATH=. <project .venv>/bin/python -m pytest tests/test_run_settings.py tests/test_data_paths.py tests/test_pipeline_runner.py tests/api/test_gc.py -q -p no:cacheprovider`: **90 passed**. Original runner test modules (`test_parser_exec_failures.py`, `test_carve_streaming.py`, `test_runner_zeek_coverage.py`): **88 passed**. `git diff --check` passed; worktree remains clean.
