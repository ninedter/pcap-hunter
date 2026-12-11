# PCAP Hunter Integrations API

[![FastAPI](https://img.shields.io/badge/FastAPI-0.135+-009688.svg)](https://fastapi.tiangolo.com/)
[![OpenAPI](https://img.shields.io/badge/OpenAPI-3.1-6BA539.svg)](https://spec.openapis.org/oas/v3.1.0)

The Integrations API lets external platforms (SOAR, SIEM, log analysis tools, custom scripts) submit PCAPs for analysis and consume extracted IOCs as a feed. It runs as a separate `uvicorn` process alongside the web workbench, sharing the same pipeline, case database, and configuration.

| | |
|---|---|
| **API version** | `3.2.0` |
| **Base URL** | `http://<host>:8000` — all business endpoints live under `/api/v1`; health probes (`/healthz`, `/readyz`) are at the root |
| **Interactive docs** | Swagger UI at `/docs`, ReDoc at `/redoc`, OpenAPI 3.1 JSON at `/api/v1/openapi.json` (all unauthenticated) |
| **Auth scheme** | `Authorization: Bearer <key>` |
| **Errors** | RFC 7807 `application/problem+json` for all route/validation errors; `AgentBoundaryMiddleware` returns bare JSON `{"detail": ...}` for `413 json_request_too_large`, `415 json_content_type_required` and `503 agent_audit_unavailable` |

> **Timestamp format:** unless noted otherwise, all timestamps in request and response bodies are **ISO 8601 in server-local time without a timezone suffix** (e.g. `2026-06-12T09:14:02.731842`). The `Last-Modified` response header is the only RFC 7231 GMT date.

---

## Table of Contents

- [Quick Start](#quick-start)
- [Authentication](#authentication)
- [API Key Management](#api-key-management)
- [Endpoints Reference](#endpoints-reference)
  - [OpenAPI Route Index](#openapi-route-index)
  - [OpenAPI Operations](#openapi-operations)
  - [OpenAPI Component Schemas](#openapi-component-schemas)
  - [Health](#health)
  - [PCAP Ingestion](#pcap-ingestion)
  - [Job Tracking](#job-tracking)
  - [Case Management](#case-management)
  - [Supporting PCAP export](#supporting-pcap-export)
  - [IOC Feed](#ioc-feed)
  - [Admin / Key Management](#admin--key-management)
- [Rate Limiting](#rate-limiting)
- [Error Handling](#error-handling)
- [Configuration Reference](#configuration-reference)
- [SIEM Integration Examples](#siem-integration-examples)
- [Architecture Notes](#architecture-notes)
- [Workbench UI API](#workbench-ui-api)

---

## Quick Start

### 1. Set a bootstrap API key and start the server

```bash
export PCAP_HUNTER_API_KEY="$(openssl rand -hex 32)"
PCAP_HUNTER_CAPTURE_EXECUTION=in-process uvicorn app.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

> The module exposes only the `create_app()` factory — the `--factory` flag is required. `uvicorn app.api.app:app` will not start.

Or with the Makefile:

```bash
make run-api       # 127.0.0.1:8000
make run-api-dev   # --reload + debug logging
```

These host development examples explicitly enable parsing in the worker process without container isolation.
On Linux, run them without Docker socket access, or use the default container mode.
The default uses a network-disabled Docker parser per capture. See the jobs configuration for
standalone Docker workers. [Running the Jobs Service](../README.md#running-the-jobs-service)

Or with Docker Compose (the `pcap-hunter-api` service binds `127.0.0.1:8000` on the host).
Compose requires `DOCKER_GID`, the Docker socket's group as containers see it, and stops
without it. Build the image, ask it for the group (`0` on Docker Desktop), then start the API
with the key exported above:

```bash
make docker-build
export DOCKER_GID="$(docker run --rm --pull never --network none \
  -v /var/run/docker.sock:/var/run/docker.sock:ro pcap-hunter:latest \
  python -c 'import os, sys; print(os.stat(sys.argv[1]).st_gid)' /var/run/docker.sock)"
docker compose up -d pcap-hunter-api
```

Starting `pcap-hunter-api` also starts the workbench and the jobs service it depends on. Keep
`DOCKER_GID` set for later `docker compose` commands; `make docker-down` stops everything
without it.

> Compose passes `PCAP_HUNTER_API_KEY` and `PCAP_HUNTER_FEED_KEY` through from your shell and sets `PCAP_HUNTER_AGENT_MODE=1`, so the API starts even with zero integration keys. Protected integration and agent routes still require their respective credentials. Outside agent mode, startup requires an integration key. See [Startup Requirement](#startup-requirement).

### 2. Verify the server is healthy

```bash
curl http://localhost:8000/healthz
# {"status": "ok"}

curl http://localhost:8000/readyz
# {"status": "ready"}
```

### 3. Submit a PCAP for analysis

```bash
curl -X POST http://localhost:8000/api/v1/pcaps \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY" \
  -F "pcap=@traffic.pcap" \
  -F "name=Incident 2026-0042"
```

Response (202 Accepted):

```json
{
  "job_id": "j_7d4e9f21",
  "case_id": "c4a1b2d9",
  "status": "queued",
  "links": {
    "status": "/api/v1/jobs/j_7d4e9f21",
    "result": "/api/v1/jobs/j_7d4e9f21/result",
    "case": "/api/v1/cases/c4a1b2d9"
  }
}
```

> Job IDs carry a `j_` prefix; case IDs are bare 8-character hex strings (no `c_` prefix).

### 4. Poll for completion

```bash
curl http://localhost:8000/api/v1/jobs/j_7d4e9f21 \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY"
```

### 5. Retrieve the IOC feed

```bash
curl "http://localhost:8000/api/v1/iocs.json?min_score=50" \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY"
```

There is also an end-to-end smoke test you can run against a live local server: `make smoke-api` (wraps `scripts/api_smoke_test.sh`).

---

## Authentication

Every request (except `/healthz`, `/readyz`, and the documentation endpoints) requires a Bearer token in the `Authorization` header:

```
Authorization: Bearer <token>
```

### Auth Sources (checked in order)

| Priority | Source | Token Format | How to Set |
|----------|--------|-------------|------------|
| 1 | Environment variable (main) | Any string | `PCAP_HUNTER_API_KEY=...` |
| 2 | Environment variable (feed) | Any string | `PCAP_HUNTER_FEED_KEY=...` |
| 3 | Database-backed integration keys | `phk_` prefix + 32 hex chars | Created via admin endpoints (`POST /api/v1/admin/keys`) or legacy Streamlit UI |
| — | Case-scoped agent credentials (case-scoped agent routes) | `pha_` prefix | Created via `POST /api/v1/admin/agents` or **Settings → Agent access** |

Environment-variable keys are checked first using constant-time comparison (no database query). If neither matches, integration routes SHA-256 hash the token and look it up in the API key database. Expired and revoked DB keys fail with the same `invalid_key` error as unknown tokens — callers deliberately cannot distinguish key states. Case-scoped agent routes (all `/api/v1/agent/*` routes **plus** the six read-only case/analysis evidence routes listed below) authenticate exclusively against the agent credential registry (`pha_` tokens); passing a `full` or `feed` integration key there fails with `401 invalid_agent_key`.

### Credential Scopes & Access

| Credential / Scope | Access | Typical Use |
|--------------------|--------|-------------|
| `full` | Ingress (`POST /api/v1/pcaps`, `GET /api/v1/jobs/{job_id}`, `GET /api/v1/jobs/{job_id}/result`, `GET`/`DELETE /api/v1/cases/{case_id}`, `GET /api/v1/cases/{case_id}/report.pdf`, `POST /api/v1/analyses/{analysis_id}/lineage-filters`, `POST /api/v1/analyses/{analysis_id}/supporting.zip`), Findings (`GET /api/v1/analyses/{analysis_id}/findings`, `POST /api/v1/analyses/{analysis_id}/findings/{finding_id}/suppress`), Egress (`/api/v1/iocs.*`, `/api/v1/iocs/stix`), Admin (`/api/v1/admin/keys*`, `/api/v1/admin/usage/summary`), and Agent Administration (`/api/v1/admin/agents*`). **Not** accepted on case-scoped agent routes (returns `401 invalid_agent_key`). | SOAR integrations, admin scripts, provisioning agent grants |
| `feed` | Egress IOC feed endpoints only (`GET /api/v1/iocs.json`, `GET /api/v1/iocs.csv`, `GET /api/v1/iocs.stix`, `GET /api/v1/iocs/stix`) | SIEM pull agents, threat intel platforms |
| Case-scoped agent (`pha_`) | All `/api/v1/agent/*` routes **and** the six case/analysis evidence routes (`GET /api/v1/cases/{case_id}/analyses`, `GET /api/v1/analyses/{analysis_id}/manifest`, `GET /api/v1/analyses/{analysis_id}/evidence`, `GET /api/v1/analyses/{analysis_id}/flows`, `GET /api/v1/analyses/{analysis_id}/evidence/{evidence_id}`, `GET /api/v1/analyses/{analysis_id}/indicator`), restricted to the grant's allowed `case_ids`, `permissions`, expiry, and request/submission budgets. Cannot administer keys, change settings, delete cases, or call `full`/`feed` integration routes. | Threat-hunting agents and local stdio MCP adapter |

- `PCAP_HUNTER_API_KEY` grants `full` scope.
- `PCAP_HUNTER_FEED_KEY` grants `feed` scope.
- Database-backed `phk_` keys carry their scope (`full` or `feed`) in the key record.
- `full` implies `feed` — a full-scope key can pull the IOC feed, but cannot act as a case-scoped agent credential on `/api/v1/agent/*` or the six agent-authenticated `/api/v1/cases/{case_id}/analyses` and `/api/v1/analyses/{analysis_id}/*` evidence routes.

### Startup Requirement

Outside agent mode, the API refuses to start unless at least one integration key source is available (`PCAP_HUNTER_API_KEY`, `PCAP_HUNTER_FEED_KEY`, or an active database-backed `phk_` key).

With `PCAP_HUNTER_AGENT_MODE=1`, the API can start without integration keys. Compose enables this mode. Protected integration routes still require a valid key with the appropriate scope, and case-scoped agent routes still require an active `pha_` credential.

Two softer conditions log a **startup warning** instead of refusing to boot:

- **No full-scope source** — no `PCAP_HUNTER_API_KEY` env var and no active full-scope DB key. The server starts (feed keys may still work), but ingress and admin endpoints reject every request until a full-scope source exists. The warning includes recovery instructions.
- **Keyless boot** — neither env var is set and auth relies entirely on DB-backed keys. This is a common symptom of re-upping a compose stack without re-exporting the key env vars; check the warning if clients suddenly start receiving 401s after a restart.

### Unauthenticated Documentation Endpoints

`/docs` (Swagger UI), `/redoc`, and the OpenAPI JSON (`/api/v1/openapi.json`) are **intentionally unauthenticated** — front the API with a reverse proxy if exposing it beyond localhost.

---

## API Key Management

Database-backed keys provide per-key tracking, expiration, rate limiting, and revocation without restarting the server.

### Key Format

Keys use the format `phk_<32 hex chars>` (36 characters total). Example:

```
phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8
```

- Only the SHA-256 hash is stored in the database (never the raw key).
- The prefix (first 8 characters, e.g. `phk_4f8a`) is stored for display in key lists.
- The raw key is shown **exactly once** at creation time.
- Key IDs use the format `k_<8 hex chars>` (e.g. `k_3f9c2b1a`).

### Create a Key via API

```bash
curl -X POST http://localhost:8000/api/v1/admin/keys \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "splunk-feed-puller",
    "scope": "feed",
    "description": "Splunk SOAR IOC feed integration",
    "rate_limit_rpm": 60,
    "expires_in_days": 365
  }'
```

Response (201 Created):

```json
{
  "id": "k_3f9c2b1a",
  "key": "phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8",
  "name": "splunk-feed-puller",
  "prefix": "phk_4f8a",
  "scope": "feed",
  "expires_at": "2027-06-12T09:00:00.118264",
  "rate_limit_rpm": 60
}
```

> **Save the `key` value immediately.** It cannot be retrieved later.

### Keys and the web UI

The v3 workbench does **not** create, display, or edit integration keys. **Settings → API access** is read-only: it shows the integrations service and its endpoint list. Bootstrap `full` and `feed` keys through the deployment environment (`PCAP_HUNTER_API_KEY`, `PCAP_HUNTER_FEED_KEY`), then create, list, and revoke database-backed `phk_` keys with the admin endpoints described above.

Two related paths exist:

- **Agent credentials** (`pha_`, case-scoped and expiring) are a separate mechanism created in **Settings → Agent access** — see [Agent usage and setup](AGENT_USAGE.md).
- The **legacy Streamlit interface** (`make run`) still has a visual **API Keys** tab for creating, viewing, and revoking `phk_` keys.

### Key Lifecycle

| State | Meaning |
|-------|---------|
| `active` | Normal operation |
| `expiring_soon` | Expires within 7 days |
| `expired` | Past expiration date; requests are rejected |
| `revoked` | Manually revoked; requests are rejected |

---

## Endpoints Reference

### Authentication & Runtime Error Contract

The generated OpenAPI tables below list **schema-declared** FastAPI responses only. Runtime middleware, dependencies, and handlers enforce additional authentication and error responses across every route group:

- **Credential requirements (matching the Auth column below):**
  - **Unauthenticated:** `/healthz`, `/readyz`, `/docs`, `/redoc`, and `/api/v1/openapi.json`.
  - **`full`-scope API key:** Ingress (`POST /api/v1/pcaps`, `GET /api/v1/jobs/{job_id}`, `GET /api/v1/jobs/{job_id}/result`, `GET`/`DELETE /api/v1/cases/{case_id}`, `GET /api/v1/cases/{case_id}/report.pdf`, `POST /api/v1/analyses/{analysis_id}/lineage-filters`, `POST /api/v1/analyses/{analysis_id}/supporting.zip`), Findings (`GET /api/v1/analyses/{analysis_id}/findings`, `POST /api/v1/analyses/{analysis_id}/findings/{finding_id}/suppress`), Admin (`/api/v1/admin/keys*`, `/api/v1/admin/usage/summary`), and Agent Administration (`/api/v1/admin/agents*`).
  - **`feed` or `full` API key:** Egress IOC feeds (`GET /api/v1/iocs.json`, `GET /api/v1/iocs.csv`, `GET /api/v1/iocs.stix`, `GET /api/v1/iocs/stix`).
  - **Case-scoped agent credential (`pha_`):** All `/api/v1/agent/*` routes **plus** the six evidence-retrieval routes (`GET /api/v1/cases/{case_id}/analyses`, `GET /api/v1/analyses/{analysis_id}/manifest`, `GET /api/v1/analyses/{analysis_id}/evidence`, `GET /api/v1/analyses/{analysis_id}/flows`, `GET /api/v1/analyses/{analysis_id}/evidence/{evidence_id}`, `GET /api/v1/analyses/{analysis_id}/indicator`). Passing a `full` or `phk_` key to any of these returns `401 invalid_agent_key`.
- **Runtime status codes outside the OpenAPI schema:** callers must handle `401` (missing, invalid, expired, or revoked credential), `403` (insufficient integration-key scope or missing agent permission `agent_permission_denied`), `404` (unknown case, job, analysis, or key — **including** agent requests for a case outside the grant's `case_ids`, which return `404 case_not_found` rather than `403`), `409` (for example `DELETE /api/v1/cases/{case_id}` returning `case_has_running_job` while a job is running, or `idempotency_key_conflict`), `413`/`415` (upload limits, 64 KiB JSON body limit, or non-PCAP magic bytes), `429` (rate limit or agent budget exceeded with `Retry-After`), and `503` (queue full or fail-closed `agent_audit_unavailable`).
- **Error media types:** route exceptions (`HTTPException`), routing errors (`404`/`405`), and validation errors (`422`) are formatted as RFC 7807 `application/problem+json`. Three `AgentBoundaryMiddleware` responses return bare `application/json` `{"detail": ...}` instead: `413 {"detail": "json_request_too_large"}` (JSON body over 64 KiB), `415 json_content_type_required` (unsupported request media type), and `503 {"detail": "agent_audit_unavailable"}` (fail-closed agent audit write failure, with `Retry-After: 5`) — see [Error Handling](#error-handling).

<!-- BEGIN GENERATED OPENAPI REFERENCE -->

> **Generated from `app.api.app:create_app`** (API `3.2.0`, OpenAPI `3.1.0`; snapshot: [`docs/api/openapi.json`](api/openapi.json)). Regenerate after route or schema changes with `PYTHONPATH=. python scripts/export_api_openapi.py`. Status codes below are **schema-declared** by FastAPI/OpenAPI only; authentication middleware, rate limiting, and route dependencies also return runtime status codes (such as `401`, `403`, `404`, `409`, `413`, `415`, `429`, and `503`) as RFC 7807 `application/problem+json` — except `AgentBoundaryMiddleware`'s bare JSON `413 json_request_too_large`, `415 json_content_type_required` and `503 agent_audit_unavailable`.

### OpenAPI Route Index

| Group | Method | Path | Auth | Summary | Schema-Declared Statuses |
|-------|--------|------|------|---------|--------------------------|
| Health | `GET` | `/healthz` | none | Healthz | `200` |
| Health | `GET` | `/readyz` | none | Readyz | `200` |
| Ingress (PCAPs, Jobs & Cases) | `POST` | `/api/v1/analyses/{analysis_id}/lineage-filters` | `full` | Lineage Filters | `200`, `422` |
| Ingress (PCAPs, Jobs & Cases) | `POST` | `/api/v1/analyses/{analysis_id}/supporting.zip` | `full` | Supporting Capture | `200`, `422` |
| Ingress (PCAPs, Jobs & Cases) | `GET` | `/api/v1/cases/{case_id}` | `full` | Get Case | `200`, `422` |
| Ingress (PCAPs, Jobs & Cases) | `DELETE` | `/api/v1/cases/{case_id}` | `full` | Delete Case | `204`, `422` |
| Ingress (PCAPs, Jobs & Cases) | `GET` | `/api/v1/cases/{case_id}/report.pdf` | `full` | Get Case Report | `200`, `422` |
| Ingress (PCAPs, Jobs & Cases) | `GET` | `/api/v1/jobs/{job_id}` | `full` | Get Job | `200`, `422` |
| Ingress (PCAPs, Jobs & Cases) | `GET` | `/api/v1/jobs/{job_id}/result` | `full` | Get Job Result | `200`, `422` |
| Ingress (PCAPs, Jobs & Cases) | `POST` | `/api/v1/pcaps` | `full` | Submit Pcap | `202`, `422` |
| Findings & Suppressions | `GET` | `/api/v1/analyses/{analysis_id}/findings` | `full` | List Findings | `200`, `422` |
| Findings & Suppressions | `POST` | `/api/v1/analyses/{analysis_id}/findings/{finding_id}/suppress` | `full` | Suppress Finding | `201`, `422` |
| Egress (IOC Feeds) | `GET` | `/api/v1/iocs.csv` | `feed` or `full` | Iocs Csv | `200`, `422` |
| Egress (IOC Feeds) | `GET` | `/api/v1/iocs.json` | `feed` or `full` | Iocs Json | `200`, `422` |
| Egress (IOC Feeds) | `GET` | `/api/v1/iocs.stix` | `feed` or `full` | Iocs Stix | `200`, `422` |
| Egress (IOC Feeds) | `GET` | `/api/v1/iocs/stix` | `feed` or `full` | Iocs Stix | `200`, `422` |
| Admin (API Keys) | `GET` | `/api/v1/admin/keys` | `full` | List Keys | `200`, `422` |
| Admin (API Keys) | `POST` | `/api/v1/admin/keys` | `full` | Create Key | `201`, `422` |
| Admin (API Keys) | `GET` | `/api/v1/admin/keys/{key_id}` | `full` | Get Key | `200`, `422` |
| Admin (API Keys) | `PATCH` | `/api/v1/admin/keys/{key_id}` | `full` | Update Key | `200`, `422` |
| Admin (API Keys) | `DELETE` | `/api/v1/admin/keys/{key_id}` | `full` | Revoke Key | `200`, `422` |
| Admin (API Keys) | `GET` | `/api/v1/admin/keys/{key_id}/usage` | `full` | Get Key Usage | `200`, `422` |
| Admin (API Keys) | `GET` | `/api/v1/admin/usage/summary` | `full` | Get Usage Summary | `200`, `422` |
| Agent Administration | `GET` | `/api/v1/admin/agents` | `full` | Admin List | `200`, `422` |
| Agent Administration | `POST` | `/api/v1/admin/agents` | `full` | Admin Create | `201`, `422` |
| Agent Administration | `DELETE` | `/api/v1/admin/agents/{actor_id}` | `full` | Admin Revoke | `204`, `422` |
| Agent Administration | `GET` | `/api/v1/admin/agents/{actor_id}/audit` | `full` | Admin Audit | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/agent/capabilities` | case-scoped agent (`pha_`) | Capabilities | `200`, `422` |
| Case-Scoped Agents | `POST` | `/api/v1/agent/captures` | case-scoped agent (`pha_`) | Submit | `202`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/agent/cases` | case-scoped agent (`pha_`) | List Cases | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/agent/cases/{case_id}` | case-scoped agent (`pha_`) | Summary | `200`, `422` |
| Case-Scoped Agents | `POST` | `/api/v1/agent/cases/{case_id}/drafts` | case-scoped agent (`pha_`) | Append Draft | `201`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/agent/cases/{case_id}/report.pdf` | case-scoped agent (`pha_`) | Report | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/agent/jobs/{job_id}` | case-scoped agent (`pha_`) | Job Status | `200`, `422` |
| Case-Scoped Agents | `POST` | `/api/v1/agent/jobs/{job_id}/cancel` | case-scoped agent (`pha_`) | Cancel | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/analyses/{analysis_id}/evidence` | case-scoped agent (`pha_`) | Evidence | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/analyses/{analysis_id}/evidence/{evidence_id}` | case-scoped agent (`pha_`) | Detail | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/analyses/{analysis_id}/flows` | case-scoped agent (`pha_`) | Flows | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/analyses/{analysis_id}/indicator` | case-scoped agent (`pha_`) | Indicator | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/analyses/{analysis_id}/manifest` | case-scoped agent (`pha_`) | Manifest | `200`, `422` |
| Case-Scoped Agents | `GET` | `/api/v1/cases/{case_id}/analyses` | case-scoped agent (`pha_`) | Analyses | `200`, `422` |

### OpenAPI Operations

#### Health (OpenAPI)

**`GET /healthz`** — Healthz

Schema-declared responses: `200` (Successful Response: `application/json` (object)).

**`GET /readyz`** — Readyz

Schema-declared responses: `200` (Successful Response: `application/json` (object)).

#### Ingress (PCAPs, Jobs & Cases) (OpenAPI)

**`POST /api/v1/analyses/{analysis_id}/lineage-filters`** — Lineage Filters

Build a tshark display filter and Zeek one-liners from validated fields.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `application/json` — schema `LineageQuery`.

Schema-declared responses: `200` (Successful Response: `application/json` (`LineageFilterResponse`)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`POST /api/v1/analyses/{analysis_id}/supporting.zip`** — Supporting Capture

Download the packets named by a validated filter, plus a manifest.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `application/json` — schema `LineageQuery`.

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/cases/{case_id}`** — Get Case

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `case_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`DELETE /api/v1/cases/{case_id}`** — Delete Case

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `case_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `204` (Successful Response: —); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/cases/{case_id}/report.pdf`** — Get Case Report

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `case_id` | `path` | string | yes | — | — |
| `analysis_id` | `query` | string (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/jobs/{job_id}`** — Get Job

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `job_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json` (`JobStatusResponse`)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/jobs/{job_id}/result`** — Get Job Result

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `job_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`POST /api/v1/pcaps`** — Submit Pcap

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `multipart/form-data`

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `detection_profile` | string | no | `"default"` | — |
| `egress_policy` | string | no | — | enum: `offline`, `intel-only`, `full` |
| `name` | string | no | — | — |
| `osint_enabled` | boolean | no | `false` | — |
| `pcap` | binary file | yes | — | — |
| `pyshark_packet_limit` | integer | no | — | — |
| `severity_hint` | string | no | — | — |
| `tags` | string | no | — | — |

Schema-declared responses: `202` (Successful Response: `application/json` (`PcapSubmissionResponse`)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

#### Findings & Suppressions (OpenAPI)

**`GET /api/v1/analyses/{analysis_id}/findings`** — List Findings

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `suppressed` | `query` | boolean (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json` (`UiFindingsResponse`)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`POST /api/v1/analyses/{analysis_id}/findings/{finding_id}/suppress`** — Suppress Finding

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `finding_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `application/json` — schema `SuppressionRequest`.

Schema-declared responses: `201` (Successful Response: `application/json` (`UiSuppressionCreated`)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

#### Egress (IOC Feeds) (OpenAPI)

**`GET /api/v1/iocs.csv`** — Iocs Csv

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `since` | `query` | string (nullable) | no | — | — |
| `min_score` | `query` | integer | no | `0` | range: 0..100 |
| `type` | `query` | string (nullable) | no | — | — |
| `tag` | `query` | string (nullable) | no | — | — |
| `case_id` | `query` | string (nullable) | no | — | — |
| `limit` | `query` | integer | no | `1000` | range: 1..10000 |
| `cursor` | `query` | string (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/iocs.json`** — Iocs Json

Page with the opaque `next_cursor` from the previous response. Numeric cursor values remain supported as deprecated row offsets.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `since` | `query` | string (nullable) | no | — | — |
| `min_score` | `query` | integer | no | `0` | range: 0..100 |
| `type` | `query` | string (nullable) | no | — | — |
| `tag` | `query` | string (nullable) | no | — | — |
| `case_id` | `query` | string (nullable) | no | — | — |
| `limit` | `query` | integer | no | `1000` | range: 1..10000 |
| `cursor` | `query` | string (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/iocs.stix`** — Iocs Stix

STIX 2.1 indicator bundle of the IOC feed. Timestamps are STIX UTC (``...Z``). Pass the opaque cursor from the JSON feed with the same filters. Numeric cursor values remain supported as deprecated row offsets. STIX bundles do not include a cursor.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `since` | `query` | string (nullable) | no | — | — |
| `min_score` | `query` | integer | no | `0` | range: 0..100 |
| `type` | `query` | string (nullable) | no | — | — |
| `tag` | `query` | string (nullable) | no | — | — |
| `case_id` | `query` | string (nullable) | no | — | — |
| `limit` | `query` | integer | no | `1000` | range: 1..10000 |
| `cursor` | `query` | string (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/iocs/stix`** — Iocs Stix

STIX 2.1 indicator bundle of the IOC feed. Timestamps are STIX UTC (``...Z``). Pass the opaque cursor from the JSON feed with the same filters. Numeric cursor values remain supported as deprecated row offsets. STIX bundles do not include a cursor.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `since` | `query` | string (nullable) | no | — | — |
| `min_score` | `query` | integer | no | `0` | range: 0..100 |
| `type` | `query` | string (nullable) | no | — | — |
| `tag` | `query` | string (nullable) | no | — | — |
| `case_id` | `query` | string (nullable) | no | — | — |
| `limit` | `query` | integer | no | `1000` | range: 1..10000 |
| `cursor` | `query` | string (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

#### Admin (API Keys) (OpenAPI)

**`GET /api/v1/admin/keys`** — List Keys

List all API keys (no raw key or hash exposed).

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `include_revoked` | `query` | boolean | no | `false` | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json` (array[object])); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`POST /api/v1/admin/keys`** — Create Key

Create a new API key. The raw key is only shown once in the response.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `application/json` — schema `CreateKeyRequest`.

Schema-declared responses: `201` (Successful Response: `application/json` (object)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/admin/keys/{key_id}`** — Get Key

Get details for a single API key.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `key_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json` (object)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`PATCH /api/v1/admin/keys/{key_id}`** — Update Key

Partially update an API key's mutable fields.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `key_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `application/json` — schema `UpdateKeyRequest`.

Schema-declared responses: `200` (Successful Response: `application/json` (object)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`DELETE /api/v1/admin/keys/{key_id}`** — Revoke Key

Revoke an API key (soft delete) and clear its rate limit state.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `key_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json` (object)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/admin/keys/{key_id}/usage`** — Get Key Usage

Get daily usage history for a single API key.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `key_id` | `path` | string | yes | — | — |
| `days` | `query` | integer | no | `30` | range: 1..365 |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json` (object)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/admin/usage/summary`** — Get Usage Summary

Get aggregated daily usage across all API keys.

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `days` | `query` | integer | no | `30` | range: 1..365 |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json` (object)); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

#### Agent Administration (OpenAPI)

**`GET /api/v1/admin/agents`** — Admin List

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`POST /api/v1/admin/agents`** — Admin Create

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `application/json` — schema `CreateAgent`.

Schema-declared responses: `201` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`DELETE /api/v1/admin/agents/{actor_id}`** — Admin Revoke

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `actor_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `204` (Successful Response: —); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/admin/agents/{actor_id}/audit`** — Admin Audit

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `actor_id` | `path` | string | yes | — | — |
| `limit` | `query` | integer | no | `100` | range: 1..500 |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

#### Case-Scoped Agents (OpenAPI)

**`GET /api/v1/agent/capabilities`** — Capabilities

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`POST /api/v1/agent/captures`** — Submit

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `multipart/form-data`

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `pcap` | binary file | yes | — | — |

Schema-declared responses: `202` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/agent/cases`** — List Cases

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/agent/cases/{case_id}`** — Summary

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `case_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`POST /api/v1/agent/cases/{case_id}/drafts`** — Append Draft

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `case_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Request body (required): `application/json` — schema `Draft`.

Schema-declared responses: `201` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/agent/cases/{case_id}/report.pdf`** — Report

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `case_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/agent/jobs/{job_id}`** — Job Status

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `job_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`POST /api/v1/agent/jobs/{job_id}/cancel`** — Cancel

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `job_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/analyses/{analysis_id}/evidence`** — Evidence

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `limit` | `query` | integer | no | `100` | range: 1..200 |
| `cursor` | `query` | string (nullable) | no | — | maxLength: 2048 |
| `snapshot_id` | `query` | string (nullable) | no | — | pattern: `^[a-f0-9]{64}$` |
| `type` | `query` | string (nullable) | no | — | maxLength: 32 |
| `value` | `query` | string (nullable) | no | — | maxLength: 512 |
| `source` | `query` | string (nullable) | no | — | maxLength: 512 |
| `destination` | `query` | string (nullable) | no | — | maxLength: 512 |
| `protocol` | `query` | string (nullable) | no | — | pattern: `^[A-Za-z0-9_.-]{1,32}$` |
| `start` | `query` | string (nullable) | no | — | maxLength: 40 |
| `end` | `query` | string (nullable) | no | — | maxLength: 40 |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/analyses/{analysis_id}/evidence/{evidence_id}`** — Detail

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `evidence_id` | `path` | string | yes | — | — |
| `snapshot_id` | `query` | string (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/analyses/{analysis_id}/flows`** — Flows

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `limit` | `query` | integer | no | `100` | range: 1..200 |
| `cursor` | `query` | string (nullable) | no | — | maxLength: 2048 |
| `snapshot_id` | `query` | string (nullable) | no | — | pattern: `^[a-f0-9]{64}$` |
| `type` | `query` | string (nullable) | no | — | maxLength: 32 |
| `value` | `query` | string (nullable) | no | — | maxLength: 512 |
| `source` | `query` | string (nullable) | no | — | maxLength: 512 |
| `destination` | `query` | string (nullable) | no | — | maxLength: 512 |
| `protocol` | `query` | string (nullable) | no | — | pattern: `^[A-Za-z0-9_.-]{1,32}$` |
| `start` | `query` | string (nullable) | no | — | maxLength: 40 |
| `end` | `query` | string (nullable) | no | — | maxLength: 40 |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/analyses/{analysis_id}/indicator`** — Indicator

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `value` | `query` | string | yes | — | length: 1..512 |
| `snapshot_id` | `query` | string (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/analyses/{analysis_id}/manifest`** — Manifest

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `analysis_id` | `path` | string | yes | — | — |
| `snapshot_id` | `query` | string (nullable) | no | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

**`GET /api/v1/cases/{case_id}/analyses`** — Analyses

| Parameter | In | Type | Required | Default | Notes |
|-----------|----|------|----------|---------|-------|
| `case_id` | `path` | string | yes | — | — |
| `authorization` | `header` | string (nullable) | no | — | — |

Schema-declared responses: `200` (Successful Response: `application/json`); `422` (Validation Error: `application/json` (`HTTPValidationError`)).

### OpenAPI Component Schemas

**`CreateAgent`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `case_ids` | array[string] | no | — | maxItems: 100 |
| `daily_requests` | integer | no | `2000` | range: 1..100000 |
| `daily_submissions` | integer | no | `5` | range: 0..100 |
| `expires_in_days` | integer | no | `7` | range: 1..90 |
| `name` | string | yes | — | length: 1..100 |
| `permissions` | array[string] | no | `["cases:read", "evidence:read", "jobs:read"]` | items: 1..6; items enum: `cases:read`, `evidence:read`, `jobs:read`, `captures:submit`, `notes:append`, `reports:read` |
| `requests_per_minute` | integer | no | `60` | range: 1..600 |

**`CreateKeyRequest`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `description` | string | no | `""` | maxLength: 500 |
| `expires_in_days` | integer (nullable) | no | — | min: 1 |
| `name` | string | yes | — | length: 1..100 |
| `rate_limit_rpm` | integer (nullable) | no | — | min: 1 |
| `scope` | string | no | `"feed"` | pattern: `^(full\|feed)$` |

**`Draft`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `analysis_id` | string | yes | — | length: 1..128 |
| `content` | string | yes | — | length: 1..20000 |
| `evidence_ids` | array[string] | yes | — | items: 1..100 |
| `snapshot_id` | string | yes | — | pattern: `^[a-f0-9]{64}$` |

**`HTTPValidationError`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `detail` | array[`ValidationError`] | no | — | — |

**`JobError`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `code` | string (nullable) | no | — | — |
| `detail` | string (nullable) | no | — | — |

**`JobLinks`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `case` | string | yes | — | — |
| `result` | string | yes | — | — |
| `status` | string | yes | — | — |

**`JobProgress`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `percent` | integer | no | `0` | — |
| `stage` | string (nullable) | no | — | — |
| `stages_done` | integer | no | `0` | — |
| `stages_total` | integer | no | `10` | — |

**`JobStatusResponse`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `case_id` | string | yes | — | — |
| `error` | `JobError` (nullable) | yes | — | — |
| `finished_at` | string (nullable) | yes | — | — |
| `job_id` | string | yes | — | — |
| `progress` | `JobProgress` | yes | — | — |
| `started_at` | string (nullable) | yes | — | — |
| `status` | string | yes | — | — |
| `submitted_at` | string (nullable) | yes | — | — |

**`LineageFilterResponse`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `filter` | string (nullable) | no | — | — |
| `jq` | string (nullable) | no | — | — |
| `tshark` | string (nullable) | no | — | — |
| `zeek_cut` | string (nullable) | no | — | — |

**`LineageQuery`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `dport` | integer (nullable) | no | — | — |
| `dst` | string (nullable) | no | — | — |
| `frames` | array[integer] (nullable) | no | — | — |
| `log` | string (nullable) | no | — | enum: `conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log`, `notice.log` |
| `proto` | string (nullable) | no | — | enum: `tcp`, `udp` |
| `sport` | integer (nullable) | no | — | — |
| `src` | string (nullable) | no | — | — |
| `t0` | number (nullable) | no | — | — |
| `t1` | number (nullable) | no | — | — |
| `uid` | string (nullable) | no | — | — |

**`PcapSubmissionResponse`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `case_id` | string | yes | — | — |
| `job_id` | string | yes | — | — |
| `links` | `JobLinks` | yes | — | — |
| `status` | string | yes | — | — |

**`SuppressionRequest`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `entity_type` | string (nullable) | no | — | — |
| `entity_value` | string (nullable) | no | — | — |
| `expires_at` | string (date-time) (nullable) | no | — | — |
| `reason` | string | yes | — | length: 1..2000 |
| `scope` | string | yes | — | enum: `finding`, `entity`, `detector_entity` |

**`UiEvidenceRef`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `dst` | string (nullable) | yes | — | — |
| `frames` | array[integer] | yes | — | — |
| `source` | string | yes | — | — |
| `src` | string (nullable) | yes | — | — |
| `t0` | number (nullable) | yes | — | — |
| `t1` | number (nullable) | yes | — | — |
| `uid` | string (nullable) | yes | — | — |

**`UiFinding`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `category` | string | yes | — | — |
| `confidence` | number | yes | — | — |
| `detector` | string | yes | — | — |
| `detector_version` | string | yes | — | — |
| `entities` | object | yes | — | — |
| `evidence_refs` | array[`UiEvidenceRef`] | yes | — | — |
| `evidence_sampled` | boolean | no | `false` | — |
| `id` | string | yes | — | — |
| `mitre_techniques` | array[string] | yes | — | — |
| `schema_version` | integer | yes | — | — |
| `severity` | string | yes | — | — |
| `summary` | string | yes | — | — |
| `suppressed` | boolean | yes | — | — |
| `suppression_reason` | string (nullable) | yes | — | — |
| `title` | string | yes | — | — |

**`UiFindingsResponse`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `analysis_id` | string | yes | — | — |
| `detection_profile_hash` | string (nullable) | yes | — | — |
| `detector_versions` | object | yes | — | — |
| `findings` | array[`UiFinding`] | yes | — | — |

**`UiSuppressionCreated`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `actor` | string | yes | — | — |
| `created_at` | string | yes | — | — |
| `expires_at` | string (nullable) | yes | — | — |
| `id` | integer | yes | — | — |
| `reason` | string | yes | — | — |
| `scope` | string | yes | — | — |

**`UpdateKeyRequest`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `description` | string (nullable) | no | — | maxLength: 500 |
| `expires_at` | string (nullable) | no | — | — |
| `name` | string (nullable) | no | — | length: 1..100 |
| `rate_limit_rpm` | integer (nullable) | no | — | min: 0 |
| `scope` | string (nullable) | no | — | pattern: `^(full\|feed)$` |

**`ValidationError`**

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `ctx` | object | no | — | — |
| `input` | any | no | — | — |
| `loc` | array[string \| integer] | yes | — | — |
| `msg` | string | yes | — | — |
| `type` | string | yes | — | — |

<!-- END GENERATED OPENAPI REFERENCE -->

(The framework also serves `GET /docs`, `GET /redoc`, and `GET /api/v1/openapi.json` — see [Authentication](#unauthenticated-documentation-endpoints). Detailed usage guides, curl examples, and error tables for each endpoint group follow below.)

---

### Health

#### `GET /healthz`

Liveness probe. Confirms the process is up and serving HTTP — it touches no database and requires no authentication, so it is safe (and cheap) to poll at high frequency from container orchestrators or load balancers. Read-only and idempotent; the only way it fails is if the process itself is down.

**Parameters:** none.

**Sample request:**

```bash
curl http://localhost:8000/healthz
```

**Sample response — 200 OK:**

```json
{
  "status": "ok"
}
```

**Error responses:** none — an unreachable process yields a connection error, not an HTTP status.

#### `GET /readyz`

Readiness probe. Verifies the API can actually do work: it opens the case database and executes `SELECT 1`, and checks that at least **1 GiB** of free disk space exists on the volume holding the database. Use it as the gate for routing traffic (e.g. Kubernetes `readinessProbe`, compose healthcheck). No authentication required; read-only and idempotent.

**Parameters:** none.

**Sample request:**

```bash
curl http://localhost:8000/readyz
```

**Sample response — 200 OK:**

```json
{
  "status": "ready"
}
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 503 | `http_error` | One or more checks failed; the problem body carries an additive `checks_failed` array containing `db_unavailable`, `disk_unavailable` or `disk_low` |

```json
{
  "type": "https://pcap-hunter.io/errors/http_error",
  "title": "Service Unavailable",
  "status": 503,
  "detail": "",
  "instance": "/readyz",
  "code": "http_error",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234",
  "checks_failed": ["disk_low"]
}
```

---

### PCAP Ingestion

#### `POST /api/v1/pcaps`

Submit a PCAP file for background analysis. The upload is streamed to disk in 1 MiB chunks (under `PCAP_HUNTER_API_UPLOADS_DIR`, default `data/api_uploads/<case_id>.pcap`), size-checked during the stream and magic-checked afterwards — oversized or non-PCAP uploads are deleted immediately and rejected. On acceptance the endpoint **creates a new case** (visible in the workbench's Cases view with `source = api`) and **enqueues a job** on the analysis queue, then returns `202 Accepted` with polling links. Requires `full` scope. **Not idempotent** — every successful call creates a fresh case and job, even for a byte-identical file. If the queue is full, the upload file and provisional case are removed before returning `503 queue_full`.

**Auth:** `full` scope required

**Content-Type:** `multipart/form-data`

**Parameters (form fields):**

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `pcap` | file | Yes | | PCAP or pcapng file. Must start with a valid pcap/pcapng magic signature; max size `PCAP_HUNTER_API_MAX_PCAP_BYTES` (default 2 GiB) |
| `name` | string | No | upload filename, else `api-<case_id>` | Case title |
| `tags` | string | No | `[]` | JSON array (e.g. `["soar","edr"]`) or comma-separated list (`soar,edr`) |
| `severity_hint` | string | No | `medium` | `low`, `medium`, `high`, or `critical`; unrecognized values fall back to `medium` |
| `egress_policy` | string | No | `offline` | `offline`, `intel-only`, or `full`. Controls PTR and OSINT within the worker's trusted egress policy |
| `osint_enabled` | boolean | No | policy-derived | Legacy OSINT switch; `false` disables both PTR and OSINT even when policy permits them (see below) |
| `pyshark_packet_limit` | integer | No | server default (200,000) | Cap on packets to deep-parse. Omit the field to use the default (`DEFAULT_PYSHARK_LIMIT`, 200,000). A positive value caps the packet scan. A zero or negative value scans without a packet-count limit. Deadline and worker memory limits still apply. |

Under `offline`, the job skips PTR and OSINT. Both `intel-only` and `full` permit them. At execution, the worker applies the stricter of the submitted policy and the current saved `cfg_egress_policy` (falling back to `PCAP_HUNTER_EGRESS_POLICY` when no policy is saved). A saved `offline` policy therefore caps a `full` request. Submitting `osint_enabled=false` disables PTR and OSINT under any policy. For older callers, submitting `osint_enabled=true` without `egress_policy` selects `intel-only`. Omitting both fields selects `offline`.

The upload endpoint sets `llm_enabled=False` for every policy and provides no LLM opt-in. Workbench synthesis follows its own report settings and the effective egress policy.

**OSINT enrichment:** when the effective policy and switch allow it, the worker enriches the top public IPs after analysis using provider keys from saved config (`cfg_*_key` values) or, as a fallback, the environment (`OTX_KEY`, `VT_KEY`, `ABUSEIPDB_KEY`, `GREYNOISE_KEY`, `SHODAN_KEY`). If no provider keys are configured, the job still completes with `osint_not_configured`. Public IPv6 addresses are enriched alongside IPv4. The saved OSINT response cache (`cfg_osint_cache_enabled`, off by default) controls reuse per run and per provider credential. Provider requests stop at the first redirect and accept up to 8 MiB of decoded response data. At most 100 domains are queried per run, with DNS-flagged domains first. A provider answering `429` or `5xx` is retried up to twice; after three consecutive failures or a long `Retry-After`, it is skipped for the rest of the run. PTR lookups are separately limited to the top 50 public IPs, 2 seconds per lookup and 10 seconds total, with a timeout breaker after three consecutive timeouts. The analysis `capture_metrics.egress` and provenance receipt record the effective policy, PTR coverage, provider request counts and LLM endpoint class.

**Sample request:**

```bash
curl -X POST http://localhost:8000/api/v1/pcaps \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8" \
  -F "pcap=@suspicious-traffic.pcap" \
  -F "name=Incident 2026-0042" \
  -F 'tags=["soar:tines","source:edr_alert"]' \
  -F "severity_hint=high" \
  -F "egress_policy=intel-only" \
  -F "osint_enabled=true" \
  -F "pyshark_packet_limit=100000"
```

**Sample response — 202 Accepted:**

```json
{
  "job_id": "j_7d4e9f21",
  "case_id": "c4a1b2d9",
  "status": "queued",
  "links": {
    "status": "/api/v1/jobs/j_7d4e9f21",
    "result": "/api/v1/jobs/j_7d4e9f21/result",
    "case": "/api/v1/cases/c4a1b2d9"
  }
}
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | No/malformed `Authorization` header, or unknown/expired/revoked key |
| 403 | `insufficient_scope` | Valid key but only `feed` scope |
| 413 | `pcap_too_large` | Upload exceeded `PCAP_HUNTER_API_MAX_PCAP_BYTES`; the partial file is deleted |
| 415 | `pcap_invalid_format` | First bytes are not a known pcap/pcapng magic; the file is deleted |
| 422 | `validation_error` | Malformed form field (e.g. non-boolean `osint_enabled`) |
| 429 | `rate_limit_exceeded` | DB key over its per-minute limit (`Retry-After` header set) |
| 503 | `queue_full` | Active jobs ≥ `PCAP_HUNTER_API_QUEUE_DEPTH`; response carries `Retry-After: 60` |

Example `413`:

```json
{
  "type": "https://pcap-hunter.io/errors/pcap_too_large",
  "title": "Payload Too Large",
  "status": 413,
  "detail": "pcap_too_large",
  "instance": "/api/v1/pcaps",
  "code": "pcap_too_large",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234"
}
```

Example `503` (sent with header `Retry-After: 60`):

```json
{
  "type": "https://pcap-hunter.io/errors/queue_full",
  "title": "Service Unavailable",
  "status": 503,
  "detail": "queue_full",
  "instance": "/api/v1/pcaps",
  "code": "queue_full",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234"
}
```

---

### Job Tracking

#### `GET /api/v1/jobs/{job_id}`

Poll the status of an analysis job. Returns the job's lifecycle state, stage-level progress (the worker updates the database at every pipeline stage transition), timestamps, and — for failed jobs — a structured error. Read-only and idempotent; safe to poll every few seconds. Requires `full` scope. `progress.percent` is computed as `stages_done / stages_total * 100`; finished jobs always report `percent = 100` and `stage = "Complete"` because progress is reconciled atomically with the status flip at completion (a job whose optional stages were skipped never freezes at a partial percentage).

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Description |
|-------|----|------|----------|-------------|
| `job_id` | path | string | Yes | Job ID from the submission response (`j_` + 8 hex chars) |

**Sample request:**

```bash
curl http://localhost:8000/api/v1/jobs/j_7d4e9f21 \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8"
```

**Job statuses:** `queued` | `running` | `done` | `failed` | `cancelled`

**Sample response — 200 OK (queued):**

```json
{
  "job_id": "j_7d4e9f21",
  "case_id": "c4a1b2d9",
  "status": "queued",
  "progress": {
    "stage": null,
    "stages_done": 0,
    "stages_total": 10,
    "percent": 0
  },
  "submitted_at": "2026-06-12T09:14:02.731842",
  "started_at": null,
  "finished_at": null,
  "error": null
}
```

**Sample response — 200 OK (running):**

```json
{
  "job_id": "j_7d4e9f21",
  "case_id": "c4a1b2d9",
  "status": "running",
  "progress": {
    "stage": "Zeek processing",
    "stages_done": 3,
    "stages_total": 10,
    "percent": 30
  },
  "submitted_at": "2026-06-12T09:14:02.731842",
  "started_at": "2026-06-12T09:14:03.108277",
  "finished_at": null,
  "error": null
}
```

**Sample response — 200 OK (done):**

```json
{
  "job_id": "j_7d4e9f21",
  "case_id": "c4a1b2d9",
  "status": "done",
  "progress": {
    "stage": "Complete",
    "stages_done": 10,
    "stages_total": 10,
    "percent": 100
  },
  "submitted_at": "2026-06-12T09:14:02.731842",
  "started_at": "2026-06-12T09:14:03.108277",
  "finished_at": "2026-06-12T09:15:41.557209",
  "error": null
}
```

**Sample response — 200 OK (failed):**

```json
{
  "job_id": "j_7d4e9f21",
  "case_id": "c4a1b2d9",
  "status": "failed",
  "progress": {
    "stage": "Parsing Packets",
    "stages_done": 2,
    "stages_total": 10,
    "percent": 20
  },
  "submitted_at": "2026-06-12T09:14:02.731842",
  "started_at": "2026-06-12T09:14:03.108277",
  "finished_at": "2026-06-12T09:14:19.882347",
  "error": {
    "code": "pipeline_error",
    "detail": "tshark exited with code 2"
  }
}
```

> The jobs service can also record these failure codes. See [Background Processing](#background-processing).
>
> - `interrupted_restart` applies to a legacy running job without a lease after two consecutive sweeps observe the same stale heartbeat.
> - `input_missing_after_restart` means the claimed job's capture or saved analysis input is missing.
> - `worker_crashed` means a worker or its pool exited before the job finished.
> - `capture_execution_unavailable` means the worker rejected its parser execution configuration at dispatch.
> - `pipeline_error` can indicate that isolated parsing could not start or return a usable result. Check the jobs service logs.
> - `evidence_persistence_failed` means the job could not save the analysis or complete its report update.
>
> A terminal state is final: once a job is `done`, `failed` or `cancelled`, a late write from a worker or from recovery never changes it.

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `job_not_found` | No job with this ID (also after job records age out — see retention) |

#### `GET /api/v1/jobs/{job_id}/result`

The `yara` detector (2.0.0) uses the file content hash and matched rule as the finding identity. Repeated matches combine endpoint IPs and retain up to 20 evidence references. Previously saved findings keep their original IDs. A finding-specific suppression for an older unnamed match applies only to its original ID. Review those suppressions when reanalyzing a capture.

The `tls_cert_alerts` detector (2.0.0) uses the certificate alert’s severity. Expired certificates now produce low-severity findings and self-signed certificates produce medium-severity findings. Both previously produced high-severity findings. Deep TLS analysis retains readable fields when a certificate has an undecodable field. `tls_analysis.parse_failures` counts certificate records the decoder could not load.

The `flow_exfil` detector (3.0.0) reports one finding per directed source–destination pair. Reanalysis generates pair IDs for findings previously keyed by individual flows. Exfiltration, JA3 and notice findings retain up to 20 distinct evidence references each and set `evidence_sampled` when references are omitted. JA3 and notice each retain at most 2,000 distinct findings. All detectors share the 8 MiB findings limit. When trimming is needed, the largest detector by encoded size gives up its lowest-confidence findings first. `session_artifacts.pipeline_warnings` includes `findings_truncated` and `capture_metrics.findings_omitted` gives the number of omitted findings per detector. A detector exception adds `detector_failed:<name>` to the warnings and the job continues.

Fetch the full pipeline result once the job has finished successfully. The result is the JSON blob the worker stored at completion (`Content-Type: application/json`) — packet counts, stages run, warnings, DNS/TLS findings, and beaconing records. Until the job reaches `done` this returns `409` with the job's `current_status`; jobs that finished `failed` or `cancelled` *permanently* return `409` because no result will ever exist for them. Read-only and idempotent. Requires `full` scope.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Description |
|-------|----|------|----------|-------------|
| `job_id` | path | string | Yes | Job ID (`j_` + 8 hex chars) |

**Sample request:**

```bash
curl http://localhost:8000/api/v1/jobs/j_7d4e9f21/result \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8"
```

**Sample response — 200 OK** (`dns_analysis`/`tls_analysis` are nested per-stage detail objects, abridged here; they are `{}` when the stage found nothing):

```json
{
  "case_id": "c4a1b2d9",
  "analysis_id": "9c2d1e0f-4a7",
  "packet_count": 4821,
  "duration_seconds": 12.4,
  "stages_run": ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve", "yara_scan", "osint"],
  "warnings": [],
  "summary_narrative": null,
  "mitre_techniques": ["T1071.001", "T1568.002"],
  "attack_mapping": {
    "attack_version": "19.1",
    "techniques": []
  },
  "capture_metrics": {
    "packet_count": 4821,
    "flow_count": 312,
    "parse_ratio": 1.0,
    "visibility_gaps": []
  },
  "dns_analysis": {},
  "tls_analysis": {},
  "beacon_df_records": []
}
```

New jobs reach `done` only after saving an analysis. The saved IOCs feed the [IOC Feed](#ioc-feed) endpoints. If persistence fails, the worker records `evidence_persistence_failed`. Historical results may still carry a null `analysis_id` and `analysis_persistence_failed`.

New results include the execution mode under `capture_metrics.egress.capture_execution` (`container` or `in-process`). In-process results set `capture_metrics.egress.isolation` to `none`. The saved analysis also records the input SHA-256 and byte count for isolated parsing. When available, `capture_metrics.perf` contains versioned stage measurements (wall time, child CPU, RSS high-water marks, byte counts and partial flags). Group CPU measurements can cover overlapping stages, so individual stage measurements are not additive. Historical analyses and partial jobs may have fewer measurements. [Benchmark metrics](benchmarks/README.md)

**Worker warning codes** (in `warnings`):

| Code | Meaning |
|------|---------|
| `job_deadline` | The job reached its time budget. The response can contain partial results from validated checkpoints. |
| `parser_result_incomplete` | The isolated parser ended early and the worker recovered a valid checkpoint. |
| `analysis_persistence_failed` | Historical result saved without an analysis ID or IOC feed entries. |
| `osint_not_configured` | `osint_enabled` was true but no OSINT provider keys are configured (saved config or env) |
| `osint_failed` | OSINT enrichment raised an error; analysis completed without enrichment |
| `rdns_coverage_limited` | PTR lookup cap, timeout, or total budget limited reverse-DNS coverage |
| `cloud_llm_blocked_by_egress_policy` | Saved cloud or subscription LLM was skipped under `offline` or `intel-only` |
| `yara_failed` | YARA scan over carved files raised an error |

Stage-level pipeline warnings may also appear (`pcap_count_unavailable`, `pyshark_failed`, `pyshark_no_data`, `zeek_failed`, `zeek_no_logs`, `dns_analysis_failed`, `tls_certs_failed`, `beacon_failed`, `carve_failed`) — each marks a stage that failed or produced no data without aborting the run.

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `job_not_found` | No job with this ID |
| 409 | `result_not_ready` | Job not in `done` state — in progress, **or** terminally `failed`/`cancelled` (permanent 409). The body carries an additive `current_status` field so callers can distinguish |
| 410 | `result_expired` | Job is `done` but its stored result blob has been removed (retention/cleanup) |

Example `409`:

```json
{
  "type": "https://pcap-hunter.io/errors/result_not_ready",
  "title": "Conflict",
  "status": 409,
  "detail": "",
  "instance": "/api/v1/jobs/j_7d4e9f21/result",
  "code": "result_not_ready",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234",
  "current_status": "running"
}
```

---

### Case Management

#### `GET /api/v1/cases/{case_id}`

Fetch the full case record — title, status, severity, tags, plus every persisted analysis (with its extracted IOCs) and case notes embedded. API-submitted cases are created with `status = in_progress` and the requested `severity_hint`; the same record is visible in the workbench's Cases view. Read-only and idempotent. Requires `full` scope. Note that embedded `analyses[]` can be large (the `features` object holds the full feature extraction); fetch the job result instead if you only need pipeline output.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Description |
|-------|----|------|----------|-------------|
| `case_id` | path | string | Yes | Opaque case ID |

**Sample request:**

```bash
curl http://localhost:8000/api/v1/cases/c4a1b2d9 \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8"
```

**Sample response — 200 OK** (`features`/`osint` abridged):

```json
{
  "id": "c4a1b2d9",
  "title": "Incident 2026-0042",
  "description": "",
  "status": "in_progress",
  "severity": "high",
  "created_at": "2026-06-12T09:14:02.731842",
  "updated_at": "2026-06-12T09:15:41.557209",
  "closed_at": null,
  "tags": ["soar:tines", "source:edr_alert"],
  "analyses": [
    {
      "id": "9c2d1e0f-4a7",
      "case_id": "c4a1b2d9",
      "pcap_path": "data/api_uploads/c4a1b2d9.pcap",
      "pcap_hash": "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
      "packet_count": 4821,
      "analyzed_at": "2026-06-12T09:15:40.992103",
      "features": {},
      "osint": {},
      "report": "",
      "yara_results": null,
      "dns_analysis": null,
      "tls_analysis": null,
      "iocs": [
        {
          "id": 17,
          "ioc_type": "ip",
          "value": "198.51.100.42",
          "context": "beaconing destination",
          "severity": "high"
        }
      ]
    }
  ],
  "notes": []
}
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `case_not_found` | Case ID does not exist |

#### `GET /api/v1/cases/{case_id}/report.pdf`

Render the case's PDF report **on demand**. Pass `analysis_id` to select a saved analysis in the case. Omitting it selects the most recent analysis. The default PDF attachment is named `case_<case_id>.pdf`. An explicitly selected PDF includes the analysis ID in its filename (or its digest for non-filename-safe IDs). Requires `full` scope.

Side effects and caching:

- Rendered PDFs are cached under `PCAP_HUNTER_API_REPORTS_DIR` (default `data/reports/`; legacy alias `PCAP_HUNTER_REPORTS_DIR`) and served from cache on subsequent requests, with separate cache entries for explicitly selected analyses.
- HTML and PDF render the first 65,536 characters of the saved narrative and mark truncation in the report. If Markdown exceeds the renderer’s work limits, a note introduces the retained text, which wraps across lines.
- The default report regenerates when a newer analysis arrives. Each analysis's report also regenerates when its narrative changes or a detector finding is marked benign. The server checks the analysis and narrative timestamps and the saved findings, including their current dispositions.
- Writes are atomic (temp file + rename), so a concurrent reader never sees a torn PDF.
- The PDF rendering stack (WeasyPrint) is imported lazily on the first cache miss — it is not required for the API to boot.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Description |
|-------|----|------|----------|-------------|
| `case_id` | path | string | Yes | Opaque case ID |
| `analysis_id` | query | string | No | Saved analysis belonging to this case. An unknown or foreign ID returns 404. |

**Sample request:**

```bash
curl -o case_c4a1b2d9.pdf http://localhost:8000/api/v1/cases/c4a1b2d9/report.pdf \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8"
```

**Sample response — 200 OK:** binary PDF body (`Content-Type: application/pdf`, `Content-Disposition: attachment; filename="case_c4a1b2d9.pdf"`).

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `case_not_found` | Case ID does not exist |
| 404 | `report_no_analysis` | Case exists but has no persisted analysis to render |
| 500 | `pdf_render_failed` | Rendering raised an error |
| 503 | `pdf_unavailable` | PDF rendering libraries (weasyprint/pango) are not installed on this host |

Example `503`:

```json
{
  "type": "https://pcap-hunter.io/errors/pdf_unavailable",
  "title": "Service Unavailable",
  "status": 503,
  "detail": "PDF rendering libraries (weasyprint/pango) are not installed on this host.",
  "instance": "/api/v1/cases/c4a1b2d9/report.pdf",
  "code": "pdf_unavailable",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234"
}
```

#### `DELETE /api/v1/cases/{case_id}`

Delete a case and **all** of its associated data — a full cascade. Requires `full` scope.

What gets removed:

- Database rows: analyses, IOCs, notes, tag links, and jobs belonging to the case (IOCs from this case disappear from the feed)
- Files: the uploaded PCAP, the cached PDF report, and the case's per-run Zeek/carve output directories

A running job blocks deletion with `409 case_has_running_job`. The server checks the entire case before removing any queued jobs, grants or evidence. Successful agent-case deletion retires the broker inbox and removes the owned capture. A failed filesystem cleanup returns `503 case_cleanup_pending` and can be retried. After cleanup, a repeated DELETE returns `404`. Cached reports and per-run directories receive best-effort cleanup.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Description |
|-------|----|------|----------|-------------|
| `case_id` | path | string | Yes | Opaque case ID |

**Sample request:**

```bash
curl -X DELETE http://localhost:8000/api/v1/cases/c4a1b2d9 \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8"
```

**Sample response — 204 No Content:** empty body.

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `case_not_found` | Case ID does not exist (including repeat deletes) |
| 409 | `case_has_running_job` | A job is running — also returned when a *queued* job slips into `running` mid-delete (the cancel loses the race). The body carries an additive `job_id` field |
| 500 | `case_delete_failed` | Database deletion failed; file cleanup is aborted and no files are removed |

Example `409`:

```json
{
  "type": "https://pcap-hunter.io/errors/case_has_running_job",
  "title": "Conflict",
  "status": 409,
  "detail": "",
  "instance": "/api/v1/cases/c4a1b2d9",
  "code": "case_has_running_job",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234",
  "job_id": "j_7d4e9f21"
}
```

---

#### Supporting PCAP export

Use `POST /api/v1/analyses/{analysis_id}/lineage-filters` to get display filters
and copy-ready commands from saved evidence. With a `full` integration key,
send the same lineage query to `POST /api/v1/analyses/{analysis_id}/supporting.zip`
to receive `supporting.pcapng` and `manifest.json`. Export requires access to the
original capture and a matching saved hash. Both hashing and extraction read
the same private snapshot. The export is bounded to 10,000 packets and 32 MiB.
Check `truncated` and `incomplete_search` in the manifest before using the
result as evidence.

In container mode both download endpoints wait for the shared jobs service. Each
export uses one network-disabled container to filter a read-only snapshot, remove
process metadata when present, and recount packets. The service reserves one worker
exclusively for exports. Analysis workers continue to serve the normal queue. Each
database admits up to four outstanding exports, or fewer if the configured queue
depth is lower. Each API key and the local workbench can hold up to two, including
completed downloads awaiting collection. An admission limit or a wait of 10 seconds
for the export worker returns `503 supporting_export_busy`. The same code applies
if the overall 10-minute response wait expires. Retry a busy request later.

The original request can collect its ZIP once, within 60 seconds of completion.
Delivery rechecks the case, capture identity and full-scope API credential or
configured workbench session. Private exports are omitted from job lists and job
status and result routes. An unsupported execution setting returns
`503 capture_execution_unavailable`. Disconnecting cancels the pending export. Host development with
`PCAP_HUNTER_CAPTURE_EXECUTION=in-process` runs the same export locally.

## IOC Feed

All feed endpoints require `feed` scope (a `full`-scope key also works), are read-only/idempotent, and support conditional requests via ETag. All three formats accept the **same query parameters** and apply the same dedup/ordering semantics — they differ only in serialization.

**Shared query parameters:**

| Param | Type | Default | Description |
|-------|------|---------|-------------|
| `since` | string | | ISO 8601 cutoff; only IOCs whose analysis ran at/after this instant. Compared as an **instant**, so a trailing `Z` or any UTC offset is accepted (e.g. `2026-06-01T00:00:00Z`, `2026-06-01T08:00:00+08:00`); a value with no offset is read as server-local time. Anything that is not an ISO 8601 datetime — including relative strings like `now-24h` — is rejected with `422 invalid_since` |
| `min_score` | integer | `0` | Minimum threat score, 0–100 (422 outside that range) |
| `type` | string | | Comma-separated IOC types: `ip`, `domain`, `url`, `hash` |
| `tag` | string | | Only IOCs from cases carrying this tag |
| `case_id` | string | | Restrict to a single case |
| `limit` | integer | `1000` | Results per page, 1–10000 (422 outside that range) |
| `cursor` | string | | Opaque pagination cursor from the previous JSON response's `next_cursor`. Numeric row offsets of up to 12 digits remain supported and are deprecated. Invalid cursors return `422 invalid_cursor` |

**Feed semantics:**

- **Scoring:** each indicator's `score` derives from the **worst** severity recorded across its sightings: `low` = 25, `medium` = 50, `high` = 75, `critical` = 100; `severity` is the matching label.
- **Deduplication:** the same indicator appearing in multiple analyses collapses to a single row carrying that maximum severity/score; `first_seen`/`last_seen` are the stored timestamps of the earliest and latest sightings, compared as UTC instants (an offset or `Z` is absolute; a value with no offset is server-local time, the same rule as `since`). The response keeps that sighting's original stored text. `case_ids` lists every contributing case. `mitre_techniques` contains the distinct persisted ATT&CK technique IDs observed in those contributing analyses.
- **Tags:** each case tag is one string. A comma inside a tag is preserved. CSV joins tags with `;`.
- **Filtering:** `min_score` is applied in SQL (not post-filtered), so it composes correctly with `limit`/`cursor` — pages are always full up to `limit` and no matching rows are dropped at page boundaries.
- **Ordering:** deterministic — newest sighting instant first, then indicator value and type ascending as tie-breakers. Ordering compares instants, not the text of the stored timestamps. Stable ordering makes cursor pagination reliable.
- **Pagination:** `next_cursor` is non-null when more rows match. Pass it as `cursor` with the same filters. The cursor is bound to this ordering key: a cursor issued before an ordering-key change is rejected with `422 invalid_cursor`. The cursor excludes later IOC inserts, including new observations of an existing IOC. Deletions, replacements, and edits can still affect results, and removal of the preceding page's last indicator observation can invalidate a cursor. CSV and STIX can use the same cursor as JSON and do not return one in their response. Legacy numeric offsets still work, but feeds that change between requests can repeat or skip rows with offset pagination.

**Caching:** responses include `ETag` (SHA-256 of the body), `Cache-Control: private, max-age=60`, and `Last-Modified` (RFC 7231 IMF-fixdate, e.g. `Fri, 12 Jun 2026 01:14:02 GMT`, derived from the newest sighting instant in the response, not from text order of the stored timestamps). Send `If-None-Match` with the saved ETag to receive `304 Not Modified` (empty body) when data hasn't changed. JSON, CSV, and STIX all use this validator. `If-None-Match` follows RFC 9110: it can list several entity tags (repeated header lines form one list), comparison is weak (a `W/` prefix on either side is ignored), and `*` matches any current response.

#### `GET /api/v1/iocs.json`

The primary machine-readable feed. Returns deduplicated indicators with scores, severities, tags, sighting timestamps, and contributing case IDs, plus a pagination cursor. Use it for SOAR enrichment lookups, scheduled SIEM pulls, and any client that wants structured fields.

**Auth:** `feed` scope (or `full`)

**Sample request:**

```bash
curl "http://localhost:8000/api/v1/iocs.json?min_score=50&type=ip,domain&limit=100" \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8"
```

**Sample response — 200 OK:**

```json
{
  "iocs": [
    {
      "type": "ip",
      "value": "198.51.100.42",
      "severity": "high",
      "score": 75,
      "tags": ["malware", "c2-beacon"],
      "first_seen": "2026-06-10T08:02:11.402199",
      "last_seen": "2026-06-12T09:15:40.992103",
      "case_ids": ["c4a1b2d9"],
      "mitre_techniques": ["T1071.001", "T1571"]
    },
    {
      "type": "domain",
      "value": "updates.evil-cdn.example",
      "severity": "critical",
      "score": 100,
      "tags": ["malware"],
      "first_seen": "2026-06-11T17:44:03.215587",
      "last_seen": "2026-06-11T17:44:03.215587",
      "case_ids": ["b91e0f2c", "c4a1b2d9"],
      "mitre_techniques": ["T1568.002"]
    }
  ],
  "count": 2,
  "next_cursor": null
}
```

**Sample response — 304 Not Modified** (request carried a matching `If-None-Match`): empty body, `ETag` header repeated.

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 422 | `validation_error` | Query constraint violated (e.g. `min_score=200`, `limit=0`) |
| 422 | `invalid_since` | `since` is not an ISO 8601 datetime ("since must be an ISO 8601 datetime, for example 2026-08-01T00:00:00Z.") |
| 422 | `invalid_cursor` | `cursor` is invalid, expired by removal of its boundary observation, or bound to different filters |
| 429 | `rate_limit_exceeded` | DB key over its per-minute limit |

Example `422`:

```json
{
  "type": "https://pcap-hunter.io/errors/validation_error",
  "title": "Unprocessable Entity",
  "status": 422,
  "detail": "Request validation failed.",
  "instance": "/api/v1/iocs.json",
  "code": "validation_error",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234",
  "errors": [
    { "loc": ["query", "min_score"], "msg": "Input should be less than or equal to 100", "type": "less_than_equal" }
  ]
}
```

#### `GET /api/v1/iocs.csv`

The same feed as CSV (`Content-Type: text/csv`) — built for lookup tables: Splunk lookups, Graylog CSV adapters, Wazuh CDB lists. Same query parameters, dedup, ordering, and ETag caching as the JSON feed. List-valued fields (`tags`, `case_ids`, `mitre_techniques`) are `;`-joined inside one CSV column. Values that a spreadsheet would interpret as a formula (leading `=`, `+`, `-`, `@`) are prefixed with a single quote to prevent CSV injection.

**Auth:** `feed` scope (or `full`)

**Sample request:**

```bash
curl "http://localhost:8000/api/v1/iocs.csv?min_score=25" \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8"
```

**Sample response — 200 OK** (`text/csv`):

```csv
type,value,score,severity,tags,first_seen,last_seen,case_ids,mitre_techniques
ip,198.51.100.42,75,high,malware;c2-beacon,2026-06-10T08:02:11.402199,2026-06-12T09:15:40.992103,c4a1b2d9,
domain,updates.evil-cdn.example,100,critical,malware,2026-06-11T17:44:03.215587,2026-06-11T17:44:03.215587,b91e0f2c;c4a1b2d9,
```

**Error responses:** same as `iocs.json` (401 / 422 / 429), plus `405 method_not_allowed` for non-GET methods (applies to every endpoint).

#### `GET /api/v1/iocs.stix`

The same feed as a **STIX 2.1 bundle** of `indicator` objects, for STIX-native platforms (OpenCTI, MISP, TAXII ingest scripts). Also served at the alias path **`GET /api/v1/iocs/stix`** (identical behavior). Same query parameters and caching as the other formats. Indicator IDs are deterministic (UUIDv5 of the indicator value) and the bundle `id` is a UUIDv5 of the canonical indicator objects on that page, so an unchanged page — including an empty feed — repeats the same bytes and ETag. `created`, `modified` and `valid_from` are STIX timestamps in UTC with millisecond precision and a `Z` suffix (stored local-time and offset values are converted), and `modified` is never earlier than `created`. `modified` identifies the version of an indicator: the API keeps the last version it published for each one in the case database. `created` is fixed at the indicator's first publication and stays the same in every later version; `valid_from` follows the earliest sighting. Unchanged content (pattern, label, description and `valid_from`) repeats that version, or moves it to a later sighting. Changed content, including a pattern or label corrected by an upgrade or an earlier sighting from a later import, gets a `modified` later than every version published before, so a consumer that keeps the latest `(id, modified)` replaces its copy. When no IOC holds an indicator any more, its version record is removed: case deletion and clearing all data remove it at once, and the hourly GC removes any left over. If the indicator returns, it is published again with a new `created`. Inside a pattern's string literal, backslashes and single quotes in the indicator value are escaped with a backslash (backslash first), so a value cannot terminate the literal early. IOC types map to STIX patterns:

| IOC Type | STIX Pattern |
|----------|-------------|
| `ip` | `[ipv4-addr:value = '...']` or `[ipv6-addr:value = '...']`, from the address family. An unparseable address is omitted |
| `domain` | `[domain-name:value = '...']` |
| `url` | `[url:value = '...']` |
| `hash` | `[file:hashes.MD5 = '...']`, `[file:hashes.'SHA-1' = '...']`, `[file:hashes.'SHA-256' = '...']`, or `[file:hashes.'SHA-512' = '...']` |

Hash patterns require hexadecimal text of a known digest length (MD5 32, SHA-1 40, SHA-256 64, SHA-512 128). IOC rows do not store a separate algorithm, so legacy hashes are classified by that validated length. Anything else, including a non-hex digest, is omitted. IOC rows of any other type (e.g. `ja3`) have no STIX pattern mapping and are omitted from the bundle.

Labels follow the feed severity, which is the worst sighting: `high` and `critical` are `malicious-activity`; `medium` (the default for an observation with no stronger verdict) is `anomalous-activity`; `low` is `benign`. A missing severity is `anomalous-activity`, not a malicious verdict. The indicator `description` records that severity and, when present, the score.

**Auth:** `feed` scope (or `full`)

**Sample request:**

```bash
curl "http://localhost:8000/api/v1/iocs.stix?min_score=75" \
  -H "Authorization: Bearer phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8"
```

**Sample response — 200 OK** (`Content-Type: application/json`):

```json
{
  "type": "bundle",
  "id": "bundle--f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "spec_version": "2.1",
  "objects": [
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--1ed5f9f2-3c2b-5a7e-9f31-8d2a4c6b0e17",
      "created": "2026-06-10T08:02:11.402Z",
      "modified": "2026-06-12T09:15:40.992Z",
      "pattern_type": "stix",
      "pattern": "[ipv4-addr:value = '198.51.100.42']",
      "valid_from": "2026-06-10T08:02:11.402Z",
      "labels": ["malicious-activity"],
      "description": "PCAP Hunter severity high, score 75."
    }
  ]
}
```

**Error responses:** same as `iocs.json` (401 / 422 / 429), including `invalid_since` and `invalid_cursor`.

---

### Admin / Key Management

All admin endpoints require `full` scope.

#### `POST /api/v1/admin/keys`

Create a new database-backed API key. The server generates the key material (`phk_` + 32 hex chars), stores only its SHA-256 hash, and returns the raw key **exactly once** in this response — it cannot be retrieved again. Use this to mint scoped, expiring, rate-limited credentials for each integration instead of sharing the bootstrap env-var key. New keys are usable immediately, no restart needed. Not idempotent — each call creates a distinct key.

**Auth:** `full` scope required

**Content-Type:** `application/json`

**Parameters (JSON body):**

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | Yes | | Human-readable key name (1–100 chars) |
| `scope` | string | No | `feed` | `full` or `feed` |
| `description` | string | No | `""` | Admin notes (max 500 chars) |
| `rate_limit_rpm` | integer | No | `null` (unlimited) | Requests per minute (≥ 1) |
| `expires_in_days` | integer | No | `null` (never) | Days until expiration (≥ 1) |

**Sample request:**

```bash
curl -X POST http://localhost:8000/api/v1/admin/keys \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "production-soar",
    "scope": "full",
    "description": "Tines SOAR integration key",
    "rate_limit_rpm": 120,
    "expires_in_days": 90
  }'
```

**Sample response — 201 Created** (the only response that ever contains `key`):

```json
{
  "id": "k_3f9c2b1a",
  "key": "phk_4f8a2b9c1d3e5f60718293a4b5c6d7e8",
  "name": "production-soar",
  "prefix": "phk_4f8a",
  "scope": "full",
  "expires_at": "2026-09-10T09:00:00.118264",
  "rate_limit_rpm": 120
}
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 422 | `validation_error` | Missing `name`, `scope` not `full`/`feed`, `rate_limit_rpm < 1`, etc. |

#### `GET /api/v1/admin/keys`

List all API keys, newest first. Neither the raw key nor its hash is ever included — only the display prefix. By default revoked keys are hidden; pass `include_revoked=true` for a complete audit view. Read-only and idempotent.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Default | Description |
|-------|----|------|----------|---------|-------------|
| `include_revoked` | query | boolean | No | `false` | Include revoked keys in the listing |

**Sample request:**

```bash
curl "http://localhost:8000/api/v1/admin/keys?include_revoked=true" \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY"
```

**Sample response — 200 OK** (a JSON array; empty array `[]` when no keys exist):

```json
[
  {
    "id": "k_3f9c2b1a",
    "prefix": "phk_4f8a",
    "name": "production-soar",
    "scope": "full",
    "description": "Tines SOAR integration key",
    "created_at": "2026-06-12T09:00:00.118264",
    "expires_at": "2026-09-10T09:00:00.118264",
    "revoked_at": null,
    "last_used_at": "2026-06-12T09:14:02.731842",
    "total_requests": 1234,
    "rate_limit_rpm": 120,
    "status": "active",
    "source": "admin"
  },
  {
    "id": "k_8d21c0fe",
    "prefix": "phk_77ab",
    "name": "old-splunk-key",
    "scope": "feed",
    "description": "",
    "created_at": "2026-04-02T15:21:08.004913",
    "expires_at": null,
    "revoked_at": "2026-06-01T10:05:44.310229",
    "last_used_at": "2026-06-01T09:58:12.661408",
    "total_requests": 88012,
    "rate_limit_rpm": 60,
    "status": "revoked",
    "source": "admin"
  }
]
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 422 | `validation_error` | Non-boolean `include_revoked` |

#### `GET /api/v1/admin/keys/{key_id}`

Get a single key's metadata (same shape as one entry of the list response — never the raw key or hash). The `status` field is derived live: `active`, `expiring_soon` (within 7 days of expiry), `expired`, or `revoked`. Read-only and idempotent.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Description |
|-------|----|------|----------|-------------|
| `key_id` | path | string | Yes | Key ID (`k_` + 8 hex chars) |

**Sample request:**

```bash
curl http://localhost:8000/api/v1/admin/keys/k_3f9c2b1a \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY"
```

**Sample response — 200 OK:**

```json
{
  "id": "k_3f9c2b1a",
  "prefix": "phk_4f8a",
  "name": "production-soar",
  "scope": "full",
  "description": "Tines SOAR integration key",
  "created_at": "2026-06-12T09:00:00.118264",
  "expires_at": "2026-09-10T09:00:00.118264",
  "revoked_at": null,
  "last_used_at": "2026-06-12T09:14:02.731842",
  "total_requests": 1234,
  "rate_limit_rpm": 120,
  "status": "active",
  "source": "admin"
}
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `key_not_found` | No key with this ID |

Example `404`:

```json
{
  "type": "https://pcap-hunter.io/errors/key_not_found",
  "title": "Not Found",
  "status": 404,
  "detail": "No key with id 'k_deadbeef'.",
  "instance": "/api/v1/admin/keys/k_deadbeef",
  "code": "key_not_found",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234"
}
```

#### `PATCH /api/v1/admin/keys/{key_id}`

Partially update a key's mutable fields — name, scope, description, rate limit, expiry. Omitted fields are left unchanged. Changes take effect on the next request that uses the key (no restart). Setting `rate_limit_rpm` to `0` **clears** the limit to unlimited; setting `expires_at` to a past instant expires the key immediately. If the change removes the last full-scope auth source, the response gains a `warning` field (see [lockout warning](#delete-apiv1adminkeyskey_id) below). Requires `full` scope.

**Auth:** `full` scope required

**Content-Type:** `application/json`

**Parameters:**

| Field | In | Type | Required | Description |
|-------|----|------|----------|-------------|
| `key_id` | path | string | Yes | Key ID (`k_` + 8 hex chars) |
| `name` | body | string | No | New name (1–100 chars) |
| `scope` | body | string | No | `full` or `feed` |
| `description` | body | string | No | New description (max 500 chars) |
| `rate_limit_rpm` | body | integer | No | New limit (≥ 1); `0` clears to unlimited |
| `expires_at` | body | string | No | New expiry as an ISO 8601 datetime. A trailing `Z` or a UTC offset is accepted (e.g. `2027-01-01T00:00:00Z`, `2027-01-01T08:00:00+08:00`); a value with no offset is read as server-local time. The value is stored, and returned in responses, as server-local time without an offset |

**Sample request:**

```bash
curl -X PATCH http://localhost:8000/api/v1/admin/keys/k_3f9c2b1a \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"rate_limit_rpm": 0, "description": "rate limit lifted for migration"}'
```

**Sample response — 200 OK** (full updated key record):

```json
{
  "id": "k_3f9c2b1a",
  "prefix": "phk_4f8a",
  "name": "production-soar",
  "scope": "full",
  "description": "rate limit lifted for migration",
  "created_at": "2026-06-12T09:00:00.118264",
  "expires_at": "2026-09-10T09:00:00.118264",
  "revoked_at": null,
  "last_used_at": "2026-06-12T09:14:02.731842",
  "total_requests": 1234,
  "rate_limit_rpm": null,
  "status": "active",
  "source": "admin"
}
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `key_not_found` | No key with this ID |
| 422 | `invalid_expires_at` | `expires_at` is not a valid ISO 8601 datetime string, or lies outside 1971-01-01 – 8999-12-31 |
| 422 | `validation_error` | Field constraint violated (e.g. `scope: "admin"`, empty `name`) |

Example `422` for an unparseable `expires_at` (this was a `400` before; the code is unchanged):

```json
{
  "type": "https://pcap-hunter.io/errors/invalid_expires_at",
  "title": "Unprocessable Entity",
  "status": 422,
  "detail": "expires_at must be a valid ISO 8601 datetime string between 1971-01-01 and 8999-12-31, for example 2027-01-01T00:00:00Z.",
  "instance": "/api/v1/admin/keys/k_3f9c2b1a",
  "code": "invalid_expires_at",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234"
}
```

#### `DELETE /api/v1/admin/keys/{key_id}`

Revoke a key (soft delete — the record is kept for audit, with `revoked_at` set). The key stops authenticating immediately and its in-memory rate-limit window is cleared. Revocation is permanent; there is no un-revoke. **Idempotent in effect:** revoking an already-revoked key returns `200` again. Requires `full` scope.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Description |
|-------|----|------|----------|-------------|
| `key_id` | path | string | Yes | Key ID (`k_` + 8 hex chars) |

**Sample request:**

```bash
curl -X DELETE http://localhost:8000/api/v1/admin/keys/k_3f9c2b1a \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY"
```

**Sample response — 200 OK:**

```json
{
  "status": "revoked",
  "id": "k_3f9c2b1a"
}
```

**Lockout warning:** if a PATCH (e.g. scope change to `feed`, or setting an immediate expiry) or DELETE removes the **last full-scope auth source** (no `PCAP_HUNTER_API_KEY` env var and no remaining active full-scope DB key), the mutation still succeeds but the response gains an additive `"warning"` field with recovery instructions:

```json
{
  "status": "revoked",
  "id": "k_3f9c2b1a",
  "warning": "No full-scope auth source remains — ingress and admin endpoints (including key creation) will reject every request. Recover by setting the PCAP_HUNTER_API_KEY environment variable and restarting the API service, then use that key to create a full-scope database key with POST /api/v1/admin/keys (body: {\"name\": \"...\", \"scope\": \"full\"})."
}
```

The same condition is logged server-side. Feed endpoints keep working for feed-scope keys; everything else rejects until a full-scope source exists again.

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `key_not_found` | No key with this ID |

#### `GET /api/v1/admin/keys/{key_id}/usage`

Per-key daily request counts for capacity planning and anomaly spotting. Days with zero requests are omitted (no zero-filled rows); entries are ordered by date **ascending**. Counts are flushed from memory to the database every 60 seconds, so the current minute's requests may not be visible yet. Read-only and idempotent.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Default | Description |
|-------|----|------|----------|---------|-------------|
| `key_id` | path | string | Yes | | Key ID (`k_` + 8 hex chars) |
| `days` | query | integer | No | `30` | Lookback window in days (1–365) |

**Sample request:**

```bash
curl "http://localhost:8000/api/v1/admin/keys/k_3f9c2b1a/usage?days=7" \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY"
```

**Sample response — 200 OK:**

```json
{
  "key_id": "k_3f9c2b1a",
  "usage": [
    { "date": "2026-06-11", "requests": 890 },
    { "date": "2026-06-12", "requests": 1234 }
  ]
}
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 404 | `key_not_found` | No key with this ID |
| 422 | `validation_error` | `days` outside 1–365 |

#### `GET /api/v1/admin/usage/summary`

Aggregated daily request counts **across all DB-backed keys** (env-var key traffic is not tracked here). Same windowing and flush semantics as the per-key endpoint. Read-only and idempotent.

**Auth:** `full` scope required

**Parameters:**

| Param | In | Type | Required | Default | Description |
|-------|----|------|----------|---------|-------------|
| `days` | query | integer | No | `30` | Lookback window in days (1–365) |

**Sample request:**

```bash
curl "http://localhost:8000/api/v1/admin/usage/summary?days=30" \
  -H "Authorization: Bearer $PCAP_HUNTER_API_KEY"
```

**Sample response — 200 OK:**

```json
{
  "usage": [
    { "date": "2026-06-10", "requests": 4102 },
    { "date": "2026-06-11", "requests": 3987 },
    { "date": "2026-06-12", "requests": 2210 }
  ]
}
```

**Error responses:**

| Status | Code | When |
|--------|------|------|
| 401 | `missing_or_malformed_auth` / `invalid_key` | Auth failure |
| 403 | `insufficient_scope` | Feed-scope key |
| 422 | `validation_error` | `days` outside 1–365 |

---

## Rate Limiting

Database-backed keys can have a per-key rate limit (requests per minute). The rate limiter uses a 60-second sliding window tracked in memory (state resets on server restart).

| Key Source | Rate Limiting |
|------------|---------------|
| Environment variable (`PCAP_HUNTER_API_KEY`) | Unlimited |
| Environment variable (`PCAP_HUNTER_FEED_KEY`) | Unlimited |
| Database key with `rate_limit_rpm` set | Enforced |
| Database key with `rate_limit_rpm` null | Unlimited |

When the limit is exceeded, the API responds with:

```
HTTP/1.1 429 Too Many Requests
Retry-After: 42
Content-Type: application/problem+json

{
  "type": "https://pcap-hunter.io/errors/rate_limit_exceeded",
  "title": "Too Many Requests",
  "status": 429,
  "detail": "Rate limit exceeded. Retry after 42s.",
  "instance": "/api/v1/iocs.json",
  "code": "rate_limit_exceeded",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234"
}
```

Revoking a key clears its rate-limit window immediately.

---

## Error Handling

All route exceptions (`HTTPException`), request validation failures (`422`), method-not-allowed (`405`), and unknown-route (`404`) errors use RFC 7807 `application/problem+json` format. Three middleware-level errors returned directly by `AgentBoundaryMiddleware` use bare `application/json` `{"detail": ...}` instead:

- `413 {"detail": "json_request_too_large"}` — returned when a JSON write body exceeds 64 KiB (`65536` bytes).
- `415 {"detail": "json_content_type_required"}` — nonempty POST, PUT and PATCH bodies require `application/json` outside the two multipart capture upload endpoints.
- `503 {"detail": "agent_audit_unavailable"}` (with `Cache-Control: no-store` and `Retry-After: 5`) — returned when an authenticated agent request's audit log write fails closed.

RFC 7807 problem document format:

```json
{
  "type": "https://pcap-hunter.io/errors/invalid_key",
  "title": "Unauthorized",
  "status": 401,
  "detail": "invalid_key",
  "instance": "/api/v1/pcaps",
  "code": "invalid_key",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234"
}
```

- **401 responses carry `WWW-Authenticate: Bearer`** (RFC 6750 §3).
- **429 and `queue_full` 503 responses carry `Retry-After`.**
- **Routing-derived codes are snake_case** — e.g. a 405 yields `code: method_not_allowed`; an unmatched path yields `code: not_found`.
- **Endpoint-specific extras are additive** — some errors append fields beside the standard envelope: `current_status` (result 409), `job_id` (case-delete 409), `checks_failed` (readyz 503), `errors` (422).
- **Validation errors (422)** use `code: validation_error` and add an `errors` array of `{loc, msg, type}` entries. The raw submitted input values are deliberately omitted so secrets never echo back into error bodies:

```json
{
  "type": "https://pcap-hunter.io/errors/validation_error",
  "title": "Unprocessable Entity",
  "status": 422,
  "detail": "Request validation failed.",
  "instance": "/api/v1/admin/keys",
  "code": "validation_error",
  "request_id": "9f2c1ab4e8d34c61a2f0b7c5d9e81234",
  "errors": [
    { "loc": ["body", "scope"], "msg": "String should match pattern '^(full|feed)$'", "type": "string_pattern_mismatch" }
  ]
}
```

### Error Code Reference

| Code | Status | Description |
|------|--------|-------------|
| `missing_or_malformed_auth` | 401 | No `Authorization` header or invalid format |
| `invalid_key` | 401 | Key not found, revoked, or expired |
| `insufficient_scope` | 403 | Valid key but lacks required scope |
| `rate_limit_exceeded` | 429 | Per-key rate limit exceeded (`Retry-After` header) |
| `pcap_too_large` | 413 | File exceeds `max_pcap_bytes` |
| `pcap_invalid_format` | 415 | Missing valid PCAP/pcapng magic signature |
| `queue_full` | 503 | Job queue at capacity (`Retry-After: 60` header) |
| `job_not_found` | 404 | Job ID does not exist |
| `result_not_ready` | 409 | Job has not finished (or finished `failed`/`cancelled`); additive `current_status` field |
| `result_expired` | 410 | Result removed by retention policy |
| `case_not_found` | 404 | Case ID does not exist |
| `report_no_analysis` | 404 | Case exists but has no persisted analysis to render a PDF from |
| `pdf_unavailable` | 503 | PDF rendering libraries (weasyprint/pango) not installed |
| `pdf_render_failed` | 500 | PDF rendering raised an error |
| `case_has_running_job` | 409 | Cannot delete a case with a running job; additive `job_id` field |
| `case_delete_failed` | 500 | Database deletion failed; file cleanup aborted |
| `key_not_found` | 404 | API key ID does not exist |
| `invalid_expires_at` | 422 | `expires_at` in a key PATCH is not valid ISO 8601 |
| `invalid_since` | 422 | Feed `since` is not an ISO 8601 datetime |
| `invalid_cursor` | 422 | Feed `cursor` is malformed, belongs to different filters, or points to a boundary observation that was removed. Legacy numeric offsets of up to 12 digits are accepted |
| `validation_error` | 422 | Request body/query validation failed (see `errors` array) |
| `method_not_allowed` | 405 | HTTP method not supported on this route |
| `not_found` | 404 | Unknown route (no handler matched the path) |
| `http_error` | varies | Generic fallback for errors without a specific code — notably the readyz 503 (additive `checks_failed` field) |

### Request Tracing

Every response includes an `X-Request-ID` header (a generated UUID hex when you don't send one). Send your own via the request to correlate with your logs — values are sanitized to `[a-zA-Z0-9-_.]` and truncated to 128 chars:

```bash
curl -H "X-Request-ID: my-trace-001" ...
```

The server-side audit log also records the ID. RFC 7807 errors use `application/problem+json`. Problem documents include the same ID in their `request_id` field. Bare JSON middleware errors carry it only in the response header.

---

## Configuration Reference

All settings are read from environment variables at startup. Defaults are suitable for local development.

### Server

| Variable | Default | Description |
|----------|---------|-------------|
| `PCAP_HUNTER_API_HOST` | `127.0.0.1` | Bind address setting. Note: the bundled launchers (`make run-api`, compose) pass `--host` explicitly to uvicorn — set both if you change one |
| `PCAP_HUNTER_API_PORT` | `8000` | Bind port setting (same caveat as host) |
| `PCAP_HUNTER_CAPTURE_EXECUTION` | `container` | Set `in-process` explicitly for host development without container isolation. Only native macOS and Windows Python processes may use this mode with a Docker socket. On Linux, including in containers, a configured or visible Docker socket blocks in-process parsing at startup and before each parser command. See `capture_metrics.egress` in the result. |
| `PCAP_HUNTER_JOB_IMAGE` | Set by Compose | Trusted local runtime image used for parser containers. A standalone Docker worker must set it. |
| `PCAP_HUNTER_JOB_STAGING` | Set by Compose | Private parser-result staging directory accessible to the local Docker daemon. A standalone Docker worker must set it. |
| `PCAP_HUNTER_JOB_INPUT_STAGING` | Same as result staging for a standalone worker | Alternate directory for the per-capture snapshot. Compose uses a separate disk-backed input volume. |
| `PCAP_HUNTER_JOBS_MODE` | `in-process` (`external` in Compose) | Runs the jobs service inside a standalone server or submits to an external jobs service |
| `PCAP_HUNTER_API_WORKERS` | cgroup-aware half CPU count, capped by 1.5 GiB/worker memory budget (min 1) | Sizes the jobs service's analysis process pool. In Compose, set it on `pcap-hunter-jobs` |
| `PCAP_HUNTER_API_CORS_ORIGINS` | (none — CORS disabled) | Comma-separated allowed origins. When set, CORS allows methods `GET, POST, DELETE` and headers `Authorization, Content-Type, If-None-Match, X-Request-ID`, without credentials |
| `PCAP_HUNTER_API_REQUIRE_HTTPS` | `false` | Reserved — parsed but **not currently enforced**; terminate TLS at a reverse proxy |

### Authentication

| Variable | Default | Description |
|----------|---------|-------------|
| `PCAP_HUNTER_API_KEY` | (none) | Bootstrap key with `full` scope |
| `PCAP_HUNTER_FEED_KEY` | (none) | Bootstrap key with `feed` scope |
| `PCAP_HUNTER_AGENT_MODE` | Unset (`1` in Compose) | Set to `1` to allow startup without integration keys. Protected routes still enforce their credential requirements. |

### Limits

| Variable | Default | Description |
|----------|---------|-------------|
| `PCAP_HUNTER_API_MAX_PCAP_BYTES` | `2147483648` (2 GiB) | Maximum upload size (checked early via `Content-Length` and enforced while streaming) |
| `PCAP_HUNTER_API_QUEUE_DEPTH` | `100` | Maximum active (queued + running) jobs |
| `JOB_DEADLINE_SECONDS` | `1800` (30 min) | Per-job wall-clock budget. At the deadline the worker stops the isolated parser and skips remaining optional stages. Valid checkpoints can supply partial results with warning `job_deadline`. |
| `PCAP_HUNTER_API_UPLOAD_TIMEOUT_SEC` | `600` | Reserved — parsed but **not currently enforced** |

### Retention

| Variable | Default | Description |
|----------|---------|-------------|
| `PCAP_HUNTER_API_PCAP_TTL_DAYS` | `7` | Days to keep uploaded PCAPs |
| `PCAP_HUNTER_CASE_TTL_DAYS` | `0` | Days to keep saved cases; `0` keeps them indefinitely. `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` also disables case expiry |
| `PCAP_HUNTER_CAPTURE_TTL_DAYS` | `7` | Days to keep uploaded PCAPs; falls back to `PCAP_HUNTER_API_PCAP_TTL_DAYS` when unset |
| `PCAP_HUNTER_CARVED_TTL_DAYS` | `30` | Carved-output retention for API GC and runner pruning. Set the same value on `pcap-hunter-api` and `pcap-hunter-jobs` in Compose. Falls back to `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS` when unset. `0` keeps carved output indefinitely |
| `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS` | `30` | Legacy carved TTL fallback and cached PDF TTL (reports regenerate on demand) |
| `PCAP_HUNTER_API_JOB_TTL_DAYS` | `30` | Days to keep finished job records (afterwards `GET /jobs/{id}` returns 404) |

### Storage

| Variable | Default | Description |
|----------|---------|-------------|
| `PCAP_HUNTER_DATA_DIR` | `data` | Canonical writable data root (`DataPaths.resolve()`); explicit per-path overrides below still apply |
| `PCAP_HUNTER_API_DB_PATH` | (unset — two files) | When unset, cases live in `<data>/cases.db` and API keys in `<data>/api_keys.db`. When set, **both** repositories use this single SQLite file |
| `PCAP_HUNTER_API_UPLOADS_DIR` | `data/api_uploads` | Where submitted PCAPs are stored. See the [Compose upload directory example](../README.md#customize-the-compose-upload-directory) for a shared path |
| `PCAP_HUNTER_API_ARTIFACTS_DIR` | `data/carved` | Carved-artifact root swept by GC |
| `PCAP_HUNTER_API_REPORTS_DIR` | `data/reports` | Cache directory for on-demand PDF reports (legacy alias: `PCAP_HUNTER_REPORTS_DIR`) |

### Logging

| Variable | Default | Description |
|----------|---------|-------------|
| `PCAP_HUNTER_LOG_FORMAT` | `text` | Set to `json` for structured log lines (one JSON object per line) |
| `PCAP_HUNTER_LOG_LEVEL` | `INFO` | Standard Python level names (`DEBUG`, `WARNING`, ...) |

Application logs — including the per-request audit line (`method path -> status (ms) request_id=... key_name=...`) — are emitted by the `app.*` loggers, which the app wires up at startup so they stay visible under uvicorn and in Docker (uvicorn configures only its own loggers by default). The audit line identifies the caller as `env:main`, `env:feed`, the DB key's name, or `-`.

---

## SIEM Integration Examples

Full guides live in [`docs/api/integrations/`](api/integrations/): [Splunk](api/integrations/splunk.md) · [Elastic](api/integrations/elastic.md) · [Graylog](api/integrations/graylog.md) · [Wazuh](api/integrations/wazuh.md).

### Splunk SOAR (Phantom)

Configure an HTTP action in your Splunk SOAR playbook:

```python
# Submit PCAP artifact to PCAP Hunter
url = "http://pcap-hunter:8000/api/v1/pcaps"
headers = {"Authorization": "Bearer " + vault.get("pcap_hunter_key")}
files = {"pcap": open(artifact.pcap_path, "rb")}
data = {"name": f"SOAR-{container.id}", "tags": json.dumps(["automated", "soar"])}
response = requests.post(url, headers=headers, files=files, data=data)
job_id = response.json()["job_id"]
```

### Elastic Security / Logstash

Use the `http_poller` input to pull the IOC feed:

```ruby
# `since` must be an ISO 8601 datetime (a trailing `Z` or a UTC offset is accepted; no offset
# means server-local time). Logstash-style relative strings (e.g. "now-24h") are rejected
# with 422 `invalid_since`. Template the cutoff from your pipeline's clock; the example below
# uses a fixed date.
input {
  http_poller {
    urls => {
      pcap_hunter => {
        method => get
        url => "http://pcap-hunter:8000/api/v1/iocs.json?min_score=50&since=2026-06-01T00:00:00Z"
        headers => { "Authorization" => "Bearer ${PCAP_HUNTER_FEED_KEY}" }
      }
    }
    schedule => { cron => "*/5 * * * *" }
    codec => "json"
  }
}
```

### Graylog / Wazuh

Pull the CSV feed on a cron schedule and load into your threat intel lookup table:

```bash
#!/bin/bash
# /etc/cron.d/pcap-hunter-ioc-sync
curl -s "http://pcap-hunter:8000/api/v1/iocs.csv?min_score=25" \
  -H "Authorization: Bearer $PCAP_HUNTER_FEED_KEY" \
  -H "If-None-Match: $LAST_ETAG" \
  -o /var/lib/graylog/threat-intel/pcap-hunter-iocs.csv \
  -D /tmp/pcap-hunter-headers.txt

# Save ETag for next run
grep -i etag /tmp/pcap-hunter-headers.txt | awk '{print $2}' > /var/lib/graylog/.pcap-hunter-etag
```

### n8n / Tines / Generic Webhook

```bash
# Complete workflow: submit -> poll -> extract IOCs
JOB=$(curl -s -X POST http://localhost:8000/api/v1/pcaps \
  -H "Authorization: Bearer $KEY" \
  -F "pcap=@suspect.pcap" | jq -r .job_id)

# Poll until done (also break on failed/cancelled — both permanently return 409 on /result)
while true; do
  STATUS=$(curl -s http://localhost:8000/api/v1/jobs/$JOB \
    -H "Authorization: Bearer $KEY" | jq -r .status)
  [ "$STATUS" = "done" ] && break
  [ "$STATUS" = "failed" ] && { echo "Job failed"; exit 1; }
  [ "$STATUS" = "cancelled" ] && { echo "Job cancelled"; exit 1; }
  sleep 10
done

# Fetch result
curl -s http://localhost:8000/api/v1/jobs/$JOB/result \
  -H "Authorization: Bearer $KEY" | jq .
```

---

## Architecture Notes

### Process Model

The API runs as a separate `uvicorn` process (default port 8000) alongside the web workbench (port 8501). Both share:

- The same SQLite case database
- The same `~/.pcap_hunter_config.json` settings
- The same 10-stage analysis pipeline (`app.pipeline.runner.run_pipeline`)

API-submitted PCAPs create regular Cases that appear in the workbench's Cases view.

### Background Processing

Compose runs one `pcap-hunter-jobs` service for workbench and Integrations API analyses. Both frontends use `PCAP_HUNTER_JOBS_MODE=external` and submit jobs to the shared SQLite database. A standalone server defaults to `in-process` and runs the same jobs service internally. Set `PCAP_HUNTER_API_WORKERS` on `pcap-hunter-jobs` in Compose to size the analysis process pool. The jobs service also reserves one worker for supporting exports. Each analysis worker:

1. Claims the job and snapshots the approved PCAP path into a private staging directory.
2. Starts the default network-disabled job container. It receives only the job's own read-only input and temporary scratch or result mounts. The Docker socket is on `pcap-hunter-jobs` and the separate agent launcher.
3. Updates progress and the job heartbeat. At a deadline, it stops the parser and can use validated checkpoints for partial coverage.
4. Validates bounded outputs and saves the evidence. Isolated jobs discard the full raw Zeek logs and persist bounded samples and derived evidence. Workbench jobs can generate an optional report. Integrations API jobs can perform policy-permitted PTR and OSINT after parsing.
5. Stores the result JSON and marks the job complete. A parser startup failure never falls back to in-process execution.

For host development, `PCAP_HUNTER_CAPTURE_EXECUTION=in-process` explicitly enables parsing without container isolation. Linux developers can use the default container mode or opt in to in-process parsing in an environment without Docker socket access. The jobs service logs a warning at startup and for each capture job in this mode.

SQLite retains queued jobs across restarts. The jobs service claims available work in submission order, including eligible legacy workbench and API rows. Each claim gets a new internal lease token. If a capture or analysis input is missing when a job is claimed, the job fails with `input_missing_after_restart`.

- A running job with a lease becomes eligible for a fresh execution attempt 120 seconds after its last heartbeat. A new lease prevents the previous attempt from writing an outcome. Completion, failure, and cancellation preserve terminal states.
- A 60-second sweep handles legacy running jobs without a lease. It marks a job failed with `interrupted_restart` after two consecutive sweeps observe the same stale heartbeat.
- A failed worker process can cause in-flight jobs in the live pool to fail with `worker_crashed`. The service rebuilds a broken pool for later dispatches.

Agent-submitted captures run through the separate offline launcher, which owns their recovery. The broker drops invalid evidence rows and records their count in `parser_invalid_rows_dropped:N`. An invalid result envelope or isolation receipt fails the job with `worker_result_invalid`. A result the broker cannot read is retried with backoff and fails as `worker_result_unreadable` only at the job's 24-hour limit. A database constraint failure or exhausted persistence retries produce `evidence_persistence_failed`. The analysis and the job's completion commit in one transaction, so a saved analysis never belongs to a failed job. Database contention while staging a capture leaves the job queued for the next pass, and an admitted submission still returns `202 Accepted` with its job. Run one broker version at a time: stop the old `pcap-hunter-jobs` and `pcap-hunter-api` services before starting the new ones, as `docker compose up -d` does when it recreates them. Case evidence retains carve digests and omits disposable worker paths. See [Agent usage and setup](AGENT_USAGE.md).

### Garbage Collection

An hourly background task (`_gc_loop`) automatically cleans up:

- Uploaded PCAPs older than the capture TTL (default 7), except those needed by queued or running jobs
- Saved cases older than the case TTL (default: keep indefinitely), excluding recent analyses, report rewrites, notes, and active jobs
- Carved artifacts older than the carved TTL (default 30) — each pipeline
  run writes into its own subdirectory (`data/carved/<run_id>/`), and GC removes
  both expired loose files and expired run directories (symlinks are never
  followed). The pipeline runner uses the same TTL to prune run directories
  before the next carve run. A zero TTL disables both cleanup paths.
- Cached PDF reports older than `artifact_ttl_days` — safe to reap because the report endpoint regenerates on demand
- Finished job records older than `job_ttl_days` (default 30)
- **Rows orphaned by deleted cases** — analyses (plus their IOCs and notes), case-level notes, tag links, and jobs whose case no longer exists are reconciled out of the database on every sweep (`orphaned_rows_deleted` counter in the GC log line). This heals historical deletes that removed only the case row and would otherwise leave stale indicators serving in the IOC feed forever.

### Usage Tracking

Request counts are accumulated in memory and flushed to the SQLite database every 60 seconds (and once more at shutdown). This avoids per-request database writes while maintaining audit trails.

### Security Measures

- **Constant-time key comparison** (`secrets.compare_digest`) for env-var keys
- **SHA-256 hashing** for database key storage (raw keys are never persisted)
- **Indistinguishable key failures** — expired, revoked, and unknown keys all return the same `invalid_key` error
- **Per-key sliding-window rate limiting** (in-memory, 60-second window)
- **Request ID tracing** with sanitized input (`X-Request-ID`)
- **CSV injection prevention** in feed exports
- **STIX pattern escaping** — backslashes and single quotes in indicator values are escaped in the STIX feed
- **PCAP magic validation** before queuing analysis
- **Parameterized SQL** throughout the key repository
- **Structured audit logging** for all key CRUD operations
- **CORS origin allowlist** (not wildcard; disabled entirely when unset)
- **Sanitized error responses** (no internal paths, stack traces, or echoed input values)

---

## Database Schema

### `api_keys` Table

| Column | Type | Description |
|--------|------|-------------|
| `id` | TEXT PK | `k_` + 8 hex chars |
| `key_hash` | TEXT UNIQUE | SHA-256 hex of raw key |
| `key_prefix` | TEXT | First 8 chars for display |
| `name` | TEXT | Human-readable name |
| `scope` | TEXT | `full` or `feed` |
| `description` | TEXT | Admin notes |
| `created_at` | TIMESTAMP | Creation time |
| `expires_at` | TIMESTAMP | Optional expiration |
| `revoked_at` | TIMESTAMP | Soft-delete marker |
| `last_used_at` | TIMESTAMP | Last request timestamp |
| `total_requests` | INTEGER | Cumulative count |
| `rate_limit_rpm` | INTEGER | Requests per minute (NULL = unlimited) |
| `source` | TEXT | `admin` or `api` |

### `api_key_usage` Table

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PK | Auto-increment |
| `key_id` | TEXT FK | References `api_keys.id` |
| `date` | TEXT | `YYYY-MM-DD` |
| `requests` | INTEGER | Daily count |

## Workbench UI API

The v3 workbench (port 8501) serves its own same-origin API under `/api/ui/*` for the bundled React client. It is **not** an integration surface: it has no API keys, accepts only loopback `Host` values and same-origin requests, and can require an `HttpOnly`, `SameSite=Strict` session cookie. Its shape may change with the bundled client. Use `/api/v1/*` for integrations. Errors here are plain `{"detail": "..."}` JSON, not problem documents. The behaviors below matter to anyone scripting against a local workbench or reading its responses in browser tools.

The token-mode session cookie is shared across ports on the same hostname. Reserve the workbench hostname for trusted services. If you also run untrusted web services, give the workbench a dedicated hostname.

**Response headers.** Every workbench response — pages, static files, `/api/ui/*` answers and the middleware's own rejections — carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` and this Content-Security-Policy (`/api/ui/*` responses also carry `Cache-Control: no-store`):

```
default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'
```

The AI report is rendered as Markdown in this origin, so the policy blocks inline and remote script, any request or image load to another origin, and framing. Images referenced by report Markdown are not fetched; the client shows an `[image omitted]` placeholder instead.

**Capture batches.** The uploads and paths endpoints admit all captures and their case in one transaction. A full queue returns HTTP 503. Path submissions accept a JSON boolean for `include_llm`. Text values return HTTP 422 before admission.

**Operator egress.** The workbench reads the saved policy, then
`PCAP_HUNTER_EGRESS_POLICY`, then `offline`. WHOIS/RDAP and local model
discovery need at least `intel-only`. Cloud model discovery and subscription
checks require `full`. These routes return HTTP `403` when the operator policy
denies the request. Local report synthesis is allowed under `offline`.

**`POST /api/ui/llm/subscription-status`** returns `ready: true` only for a subscription login with a verified tool-free report mode. A signed-in CLI can return `subscription: true` and `ready: false`. Codex 0.174.0 keeps `unified_exec` enabled when all listed features are disabled. Codex subscription reports are unavailable until a tool-free profile is verified. For Docker, update and restart the host subscription helper along with the app.

The Codex refusal identifies the installed CLI version when available. For Claude Code, the status detail distinguishes missing lockdown flags from a failed capability check. A usage-limit failure tells the user to retry after the limit resets.

**`GET /api/ui/bootstrap`** identifies the selected capture in `active_capture_name`. The dashboard's `finding_counts` groups saved, active detector findings by severity. Its alert count counts each high or critical finding once. A null `finding_counts` identifies a historical capture without detector records, whose verdict uses stored indicator severities and raw stage counters. Provider answers remain visible in Threat intel. Intel rows distinguish provider answers, failed or skipped requests, and absent scores. The system's worker readiness is `null` until the jobs service publishes a heartbeat for this database. Each `cases` row, and `GET /api/ui/cases/{case_id}`, gives the case's `created_at`, `updated_at` and `closed_at`, its notes' times and a stored naive `analyzed_at` in UTC with the `+00:00` offset. Case, note and job times are stored as naive server-local time and converted in the server's zone, so a browser in another zone shows the same moment as the analysis row. A time that already carries an offset is sent exactly as stored, and one the formatter cannot convert (for example a year that UTC conversion would put out of range) is sent unchanged. A row whose stored time the database reader cannot parse at all is outside this guarantee. On a host install in a zone with daylight saving time, the repeated autumn hour is stored twice as the same naive text and is read as its first occurrence; the Docker image runs in UTC, so its times are unambiguous. The Integrations API v1 case detail (`GET /api/v1/cases/{case_id}`) and the v1 IOC feed and CSV keep the stored text unchanged.

At finalization, an observed IOC defaults to medium. Active findings can raise its severity to high or critical. Non-global IP addresses, including private, loopback and link-local addresses, have a ceiling of medium for detector evidence. A feed request with `min_score=75` therefore excludes a private workstation whose only signal is a beacon to a high-severity public destination.

A finding-scoped benign rule discounts that finding for every IOC it names. An entity-scoped rule suppresses every finding naming that entity for the Findings verdict across matching analyses. For IOC grading, it discounts only the named entity. Marking a victim workstation benign can therefore remove its beacon finding from the verdict while the public C2 endpoint remains high in the JSON feed and carries the `malicious-activity` label in STIX. A detector-and-entity rule also requires the detector to match. An IOC becomes low when all of its supporting findings are benign for that IOC. The next repository read attempts to apply an expiry using the remaining active evidence. If the database writer is busy or the refresh fails, the read serves the last committed grades and a later connection retries. Dispositions preserve IOC row IDs and the original detector findings.

**`GET /api/ui/jobs`** returns only the job list, `{"jobs": [...]}`, in the same shape as the `jobs` array of the bootstrap payload (`id`, `case_id`, `name`, `status`, `stage`, `progress`, `completed_stages`, `total_stages`, `stage_progress`, `stage_message`, `submitted_at`, `started_at`, `finished_at`, `error`, `stages`, `skip_reasons`). `submitted_at` is UTC with its offset, converted like the case times; `started_at` and `finished_at` stay naive server-local time. The client polls it for run progress instead of rebuilding the whole workbench state. `completed_stages` counts progress steps, so a finished job reports all of them even when some stages were skipped. Both fields are optional, so a job object without them still validates (`stages` defaults to null, `skip_reasons` to `{}`). For a finished job, `stages` holds the stage keys the run recorded: the job result's stage list, or, for an agent job whose receipt names its analysis, the stages saved on that analysis (the same list as the dashboard's `stages`). An older gzip result is read one at a time with the bounded job-result decoder. A report-only retry records its own LLM outcome. For a retry receipt from before that was tracked, `llm` counts only when the receipt holds the retry's own narrative. Otherwise its outcome is judged by the warnings beyond those it copied from the analysis: the latest evidence snapshot saved before the retry started, or one saved while it ran (never one saved after it finished). The retry's job times are naive local time and snapshot times are UTC, so a snapshot counts as before the start or after the finish only when that holds for every UTC offset (-12:00 to +14:00); one saved closer than that stays a candidate, so the same rows are judged the same by a reader in any time zone. The receipt's own LLM `attempted` and `blocked` flags win over a warning they contradict. When the outcome is still open, the AI report gets no reason, so the Run queue shows it as not recorded rather than with a reason that may be wrong. An analysis ID that is not a string names no analysis, and does not stop the other jobs from being read. A running, failed or cancelled job has the outcomes its current attempt recorded. OSINT and the AI report write how each of those stages ended (run, or not run with a fixed reason code) to the job's `stage_outcomes` column in the same statement that publishes the stage's completion. YARA does so when the worker runs the scan in-process, and when the worker publishes a deadline skip. The seven pipeline stages (packet counting through HTTP carving) get theirs together when the pipeline returns, in either execution mode; under container execution YARA's outcome is written with them. Under container execution, the Compose default, the isolated job's YARA completion is relayed without an outcome and its outcome is written with those stages when the capture job returns. Until that write, and when the job fails inside the capture job before it, `stages` stays null, so a poll can see those stages counted complete in `completed_stages` with no recorded outcome. A stage the attempt ran is listed by its key and one it did not run as `<key>_skipped`, so this list is the attempt's own record and can differ from the dashboard's until the job finishes. Starting, claiming or reclaiming a job empties the record, and an expired attempt's lease fences its late writes, so the record only ever describes the attempt that holds the job; nothing is matched against saved analyses or their times. The column was added in schema version 9, which the migration applies to case-only and combined databases alike. A job that failed or was cancelled before the column existed has no such record. It shows the record its run saved with the analysis (the run's latest evidence snapshot, the one the Dashboard counts), with every stage before the AI report that the snapshot does not list as run given as `<key>_skipped`; if the run saved nothing, it carries only the skips its settings prove. `stages` is null while the job is queued, until the attempt records an outcome, and when nothing readable records them. `skip_reasons` maps a stage key that did not run, or will not run, to why, only where the run settings or the run's record prove it: `disabled` (the option is off, including DNS and TLS analysis when Zeek is off, or no AI report was requested), `offline` or `egress_policy`, `not_configured` (no OSINT provider keys; or no LLM model, API key or endpoint), `settings_unavailable` (the queued LLM settings snapshot is missing or no longer matches the trusted endpoint), `failed`, `deadline` or `nothing_to_scan`. For an old report retry whose own outcome stays open, a deadline in the receipt is the analysis's when every snapshot the retry may have copied holds it and the retry's own when none does; otherwise nothing is concluded from it or from its absence, so a skipped scan keeps no reason instead of `nothing_to_scan`. A finished job keeps the reason code its worker recorded when it skipped a stage. Before an active or stopped job records anything, only its run settings count. The Run queue never ticks a queued job, even when `completed_stages` or a recorded run is still on the row. For every other status, in order: the stage a running job is still inside (named by the worker, `stage_progress` below 100) is in progress; a stage listed in `stages` shows that recorded outcome, done or skipped, and a reason for the same stage is the note on that outcome; a stage with a reason and no recorded outcome is skipped. A stage with none of these has only the completion counter, which also counts stages the worker passed over: it is shown as skipped when the worker's own message for it (`stage_message` of the stage the job names) starts with "Skipped", and otherwise keeps the counter's tick, as before stages were recorded. It ticks only recorded stages of a finished job, and shows a finished job's AI report with neither a record nor a reason as not recorded.

**`PUT /api/ui/settings`** validates the submitted settings object before saving anything:

- The workbench submits edited fields only. Omitted fields retain their values. Privacy placeholders in submitted values cause a 422 response.
- Unknown keys are ignored, `null` leaves a value unchanged, and a blank secret keeps the stored one.
- Numeric settings must be whole numbers in range (`cfg_pyshark_limit` 0–1,000,000,000, where `0` means unlimited; `cfg_osint_top_ips` 0–1000), coordinates must be valid latitude/longitude, booleans must be `true`/`false`, text is limited to 2,048 characters without control characters, and provider base URLs must be plain `http(s)` API URLs without credentials, query or fragment.
- If any field is rejected, nothing is saved and the response is `422`:

```json
{
  "detail": "Settings were not saved: cfg_osint_top_ips must be between 0 and 1000.",
  "errors": [
    { "field": "cfg_osint_top_ips", "message": "must be between 0 and 1000" }
  ]
}
```

- A stored provider key is bound to the origin (scheme, host and port) it was saved for. When a save moves `cfg_openai_base_url` or `cfg_llm_endpoint` to a different origin without supplying a new key in the same request, the stored key (`cfg_openai_cloud_key` or `cfg_openai_key` respectively) is cleared rather than sent to the new host, and the success response says so:

```json
{
  "saved": true,
  "cleared_keys": ["cfg_openai_cloud_key"],
  "notice": "The provider API URL now points at a different host, so its stored API key was cleared. Enter the key for the new host and save again."
}
```

**Malformed request bodies.** On `/api/ui/*` endpoints that take a JSON object (settings, cases, notes, capture paths), a body that is not valid JSON returns `400` with `{"detail": "invalid_json"}`; valid JSON that is not an object returns `422` (for settings, `{"detail": "settings_object_required"}`).

## Case-scoped agent API

See [agent setup and contracts](AGENT_USAGE.md) for dedicated `pha_` credentials, case grants, expiry, request/submission budgets, and local MCP configuration. These credentials cannot invoke legacy `full`/`feed` routes.

| Route | Permission |
| --- | --- |
| `GET /api/v1/agent/capabilities` | Valid agent credential |
| `GET /api/v1/agent/cases` and `/agent/cases/{case}` | `cases:read` |
| `GET /api/v1/cases/{case}/analyses` | `cases:read` |
| `GET /api/v1/analyses/{analysis}/manifest`, `/evidence`, `/flows`, `/indicator`, `/evidence/{record}` | `evidence:read` |
| `GET /api/v1/agent/jobs/{job}` | `jobs:read` |
| `GET /api/v1/agent/cases/{case}/report.pdf` | `reports:read` |
| `POST /api/v1/agent/captures` | `captures:submit`; multipart `pcap` only; idempotency required |
| `POST /api/v1/agent/jobs/{job}/cancel` | `captures:submit`; submitting agent only |
| `POST /api/v1/agent/cases/{case}/drafts` | `notes:append`; valid evidence references; idempotency required |

Every resource operation also checks the explicit case grant. Evidence and flows accept typed exact filters, signed cursors, optional snapshot IDs, and limits 1–200. Flow time filters use ISO 8601 with a UTC offset. Query responses carry exact saved counts, coverage, warnings and request IDs; a partial packet parse is not a negative threat verdict. Large detector groups use bounded parts with JSON Pointer locators and ordered text fragments.

`POST/GET /api/v1/admin/agents`, `DELETE /api/v1/admin/agents/{id}`, and `GET /api/v1/admin/agents/{id}/audit` require legacy `full` administration authority. Local analyst controls are in Settings → Agent access. Agent mode allows zero-key startup without opening protected routes.

The authoritative request schemas and bounds are available in the running OpenAPI document at `/api/v1/openapi.json`. Browser access remains loopback-only; no remote MCP transport is enabled.
