### Phase 5 — package "SEC-1B: every upload parsed in the isolated job container"

Security-critical and the largest Phase 5 item. Today only agent-submitted work runs in the isolated
`network-none` job container; ordinary workbench and Integrations-API uploads are parsed in the web/API process with
only the Phase 1 env scrub, rlimits, `tshark -n` and `ZEEK_DNS_FAKE=1`. Close that gap.

1. Reuse the existing launcher in `app/agents/supervisor.py` — do not write a second container launcher. Factor the
   shared part into a service (suggested `app/services/job_container.py`) that both the agent supervisor and the
   queue use, so there is exactly one place that builds the container arguments (`--network none`, read-only root
   where possible, scrubbed env, rlimits, `--init`, bounded tmpfs, the capture bind-mount read-only, the result
   directory the only writable mount).
2. Route `app/api/queue.py` pipeline execution through it for workbench and API uploads. Keep the in-process path as
   an explicitly selected fallback for environments without a container runtime, chosen by a single documented
   setting, with a recorded provenance/egress receipt that says which path ran. Never silently fall back.
3. Preserve existing behaviour that Phase 1/2 added: job deadlines and partial results, carve/YARA caps, the trusted
   egress ceiling applied at execution, the central LLM snapshot, retention TTLs, and the error redaction.
4. Tests: the container argv (asserted field by field, including `--network none` and the absent
   `PCAP_HUNTER_API_KEY`), a deadline that kills the container and still yields a partial result, a capture path
   outside the allowed root rejected before launch, result-file size caps, and the fallback path recording its
   receipt. Keep every test offline and do not require a running Docker daemon for the unit tests (assert on the
   built command, and mark the one real end-to-end acceptance test so the orchestrator can run it under Docker).

**You own:** `app/services/job_container.py` (new), the execution path in `app/api/queue.py`, the shared launcher
extraction in `app/agents/supervisor.py`, the setting + its documentation, tests. **Do not edit:** detector logic,
frontend, the jobs-service worker-pool package's files (coordinate with the orchestrator if they overlap).

Acceptance: full pytest, ruff, an unchanged detection digest, and a real Docker acceptance run (the orchestrator runs
the image gate — give exact commands in your report).
