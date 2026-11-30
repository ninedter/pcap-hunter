### Phase 0 — package B "detection & config correctness": B3, B6, B10, B11, B12

Read rows B3, B6, B10, B11 and B12 of the Phase 0 table in the plan.

1. **B3 — Shodan API key can be persisted into case evidence.** Shodan's key is a query parameter; `str(e)` of a
   `requests` `ConnectionError` contains the full URL with `?key=…`, and that string is stored as `_error` in
   `analysis.osint` and returned by the case APIs (`app/pipeline/osint.py`). Add one redaction helper (e.g.
   `redact_secrets(text)` in `app/pipeline/osint.py` or `app/security/`) that masks credential-bearing query
   parameters (`key`, `apikey`, `api_key`, `token`, `access_token`, … case-insensitive) and any literal configured
   key value, and apply it everywhere a provider error string is stored or logged, for every provider, not just
   Shodan. Regression test with a real `requests.exceptions.ConnectionError` built from a URL that has `?key=SECRET`
   (verbatim requests message shape) → stored `_error` does not contain `SECRET`. (Migrating rows already in the DB
   is Phase 1; don't do it here.)
2. **B6 — the same JA3 hash maps to different malware families.** `app/pipeline/ja3.py` and
   `app/threat_intel/attack_mapping.py` both carry JA3 → family labels and disagree (e.g. "Cobalt Strike" vs
   "Emotet"/"TrickBot"). Make `ja3.py` the single source of truth: `attack_mapping.py` must import/derive from it,
   with no second hash table. Where the two disagree, pick the attribution supported by a public source (abuse.ch
   SSLBL JA3 list, Salesforce JA3 repo, vendor write-ups) and cite the source in a code comment; if a hash is
   genuinely ambiguous, label it as such ("shared by X and Y") rather than guessing. Test: every JA3 known to
   `attack_mapping` resolves to exactly the `ja3.py` label.
3. **B10 — IPv6 dropped from correlation.** `app/analysis/correlation.py` filters with `is_public_ipv4` only, while
   OSINT and STIX handle IPv6. Accept public IPv6 too (reuse an existing helper if one exists, otherwise
   `ipaddress.ip_address(x).is_global`, being careful with IPv4-mapped / link-local / ULA / documentation ranges).
   Test with production-shape correlation inputs containing a global IPv6, a ULA and a link-local address.
4. **B11 — dead LLM env fallbacks in the worker.** In `app/api/queue.py` the LLM-settings resolution does
   `saved.get("cfg_llm_provider") or os.getenv("LLM_PROVIDER", ...)`, but `ConfigManager.load()` merges
   `DEFAULT_CONFIG` (`app/utils/config_manager.py`), so the default `"lmstudio"` always wins and the env var is
   dead; the same goes for model, language, context-window and unlimited-context env vars. Tests stubbed `load()`
   without defaults, which hid it. Fix the precedence to: value explicitly saved by the user → env var → built-in
   default. Implement it by being able to tell explicitly saved keys apart from defaults (e.g. a
   `ConfigManager.load_saved()` / `explicit_keys()` API), not by comparing against default values. Keep the
   subscription-auth provider logic on this branch working (see `app/llm/subscription*.py` and its tests).
   Regression tests must use a REAL `ConfigManager` (tmp config path) so `DEFAULT_CONFIG` is merged.
5. **B12 — latent fail-open on the secret list.** `public_config()` in `app/web/state.py` keeps its own hard-coded
   secret set instead of using `SENSITIVE_KEYS` from `app/utils/config_manager.py`. Use `SENSITIVE_KEYS` (and check
   whether any subscription/token-file or other secret keys added on this branch are missing from
   `SENSITIVE_KEYS` itself). Test: for every key in `SENSITIVE_KEYS`, a configured value never appears in
   `public_config()` output and `configured_providers[key]` is `True`.

**You own:** `app/pipeline/osint.py`, `app/pipeline/ja3.py`, `app/threat_intel/attack_mapping.py`,
`app/analysis/correlation.py`, `app/utils/config_manager.py`, the LLM-settings/env-resolution section of
`app/api/queue.py`, `app/web/state.py::public_config`, and tests for these.
**Do not edit:** `app/agents/*`, `app/database/*`, `app/api/routers/*`, `app/reports/*`, the persistence and
process-pool sections of `app/api/queue.py`, other `app/pipeline/*` files, `app/api/settings.py`,
`docker-compose.yml`, `Makefile`, CI, requirements files, README.
