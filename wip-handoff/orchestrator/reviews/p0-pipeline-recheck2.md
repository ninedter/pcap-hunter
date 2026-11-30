# p0-pipeline re-review (e2aee1c)

1. **FIXED — cross-report chart swap.** `app/reports/chart_images.py:151-175,200-205,232-312` gives each batch its own `Kaleido(n=1)` instance and result list. A real two-thread Chrome probe returned red (255,0,0) for case A and blue (0,0,255) for case B; neither swapped.
2. **NOT FIXED in full — startup/render failure teardown.** Startup and render hangs now return bounded omission results, and a real mid-render hang killed its browser process. But `app/reports/chart_images.py:105-120,286-298` cannot bound a synchronous stall inside `Kaleido.close()`: `asyncio.wait_for` cannot interrupt the blocked event loop, and the outer join returns before the process-kill code runs. With a 13-second injected synchronous close stall and real Chrome, the batch returned after 11.15 seconds with an omission result while `ps -p 91613` still showed its live Choreographer/Chrome wrapper. It disappeared only five seconds later when close resumed. An indefinite stall can leave the browser alive indefinitely after the PDF request returns.
3. **FIXED — truncated carve fragment.** `app/pipeline/carve.py:137-147,184-215` discards unterminated stdout on timeout while retaining completed records. The real-child regression in `tests/test_carve_streaming.py:317-352` passed; no two-byte artifact was produced.
4. **FIXED — old Kaleido singleton timeout poisoning.** Production code no longer calls the global sync server or mutates `_global_server`/`_initialized`. A real timed-out chart batch was followed by a normal one (second URI length 57,262), and a real mid-render timeout left no matching browser process for that batch.

**New issue — major:** The blocked-close case above leaves a browser process running after the request has reported a timeout. The existing tests use cooperative `asyncio.sleep` in `close()` and miss synchronous blocking. Preserve a process handle that the timeout path can kill independently of the blocked event-loop thread, and add a regression that checks `ps` or child liveness at return.

**Remaining requirement gap — moderate:** `app/reports/chart_images.py:98-103,121-125` still reads Kaleido private fields (`_main_render_coroutines`, `_watch_dog_task`, `_html_tmp_dir`). The global sync server is gone, but the brief's no-private-attributes condition is unmet; these cleanup assumptions can drift with Kaleido versions.

**Verification:** Requested touched-test command passed: **153 passed in 65.97s**. Real Chrome probes also covered mid-render timeout, timeout then healthy report, concurrent red/blue reports, and `ps` after timeout. No Docker or repository edits; worktree remained clean.

**Verdict: FIX AGAIN.**
