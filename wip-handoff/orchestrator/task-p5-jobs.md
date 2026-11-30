### Phase 5 — package "one worker pool owned by a jobs service" (STRAT-7)

Today the web app and the API each own job execution machinery. Collapse it to one.

1. Introduce a jobs service (suggested `app/services/jobs.py`) that owns the single worker pool, the queue, job
   lifecycle (`jobs.kind` from Phase 2), deadlines, cancellation and result persistence. The web layer
   (`app/web/`) and the API layer (`app/api/`) may ONLY enqueue and read status/results — no worker threads or
   processes started outside the service.
2. Keep the existing public behaviour: job kinds, progress reporting, deadline → partial result, the trusted egress
   ceiling applied at execution, the central LLM snapshot at enqueue, retention of job results, and the typed UI
   response models from Phase 2 (`app/contracts/ui.py`) — the wire shape must not change, and the OpenAPI snapshot
   must stay identical unless you regenerate it deliberately and explain why.
3. Shutdown must be clean: no orphaned children, no zombie processes (the image runs with `--init`), and an
   in-flight job must either finish or be recorded as cancelled — never silently lost.
4. Tests: concurrent enqueue from both layers served by one pool; a worker crash recorded as a failed job rather than
   hanging the queue; cancellation; deadline partials; shutdown with an in-flight job.

**You own:** `app/services/jobs.py` (new), the queue/worker code in `app/api/queue.py` and the web-side job paths in
`app/web/`, tests. **Do not edit:** detector logic, the container launcher owned by the SEC-1B package (coordinate
through the orchestrator), frontend.

Acceptance: full pytest, ruff, unchanged OpenAPI snapshot and detection digest.
