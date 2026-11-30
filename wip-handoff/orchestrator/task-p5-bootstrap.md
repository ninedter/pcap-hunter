### Phase 5 — package "bootstrap, evidence snapshot and feed paging" (PERF-7/8/9)

Three independent, measurable latency wins. Each needs a before/after number in the report.

1. **PERF-7 — bootstrap:** the dashboard bootstrap response recomputes aggregates on every request. Precompute what
   can be computed at persist time (store it with a `schema_version` through the Phase 2 contracts path, and
   recompute on read when the version is older), memoise the rest with a bounded cache invalidated on write, and add
   `GZipMiddleware` to the FastAPI app with a sensible minimum size. The typed response model in
   `app/contracts/ui.py` and the OpenAPI snapshot must not change shape.
2. **PERF-8 — evidence snapshot:** replace the per-row inserts with `executemany`, and build the snapshot payload
   OUTSIDE the write transaction so the SQLite write lock is held for as short a time as possible. Keep the existing
   ordering guarantees and the snapshot id stable — add a test asserting the snapshot id for a fixture analysis is
   unchanged by this package.
3. **PERF-9 — IOC feed:** convert `app/api/feed.py` offset paging to keyset (seek) paging on a stable ordered key.
   Keep the existing response shape; a cursor must be opaque, validated, and must not leak internal ids or allow
   injection. A client paging through a feed while new rows are inserted must not see duplicates or skips — test
   exactly that.

**You own:** the bootstrap path in `app/web/state.py` and `app/api/routers/`, `app/api/app.py` (middleware),
`app/database/evidence_store.py`, `app/api/feed.py`, tests. **Do not edit:** detector logic, frontend, the jobs
service (coordinate).

Acceptance: full pytest, ruff, unchanged OpenAPI snapshot and detection digest, unchanged evidence snapshot id, plus
measured before/after numbers for all three items.
