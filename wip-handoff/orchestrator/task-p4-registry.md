### Phase 4 — package "Finding contract + Detector registry + detection profiles + suppressions" (DET-7/ARCH-8, DET-5)

Plan Phase 4 items 2 and 5.
1. `app/contracts/findings.py`: a versioned `Finding` dataclass (id stable across re-saves: hash of detector+key
   fields, detector name+version, category, severity, confidence, title, summary, entities {ips, domains, hashes, …},
   `evidence_refs: list[EvidenceRef]` (define `EvidenceRef {source, uid, frames, t0, t1, src, dst}` here — the lineage
   package fills uids/frames), mitre techniques, suppressed flag + reason) with to/from dict + upgrade-on-read via the
   Phase 2 blob codec.
2. `app/detectors/registry.py`: a `Detector` protocol (`name`, `version`, `inputs`, `run(ctx) -> list[Finding]`) and a
   registry; wrap EVERY existing detector (DNS DGA/tunnel/fast-flux, beacon, TLS cert alerts, JA3, flow exfil/asymmetry,
   YARA, OSINT-reputation, the new notice/files/http detectors, correlation) as registered detectors producing `Finding`s
   alongside their existing outputs (don't break current payloads). `finalize_analysis` stores `findings` + a
   `{detector: version}` map + detection-profile hash per analysis (new persisted fields via a migration in
   `app/database/migrations.py`).
3. Detection profiles: `config/detection-profiles/default.yaml` (thresholds now hard-coded in `app/config.py`/detectors:
   DGA entropy, fast-flux IP count, asymmetry ratio/min bytes, beacon gates, C2 ports, http rarity gates …) loaded and
   validated (PyYAML, schema with clear errors), selectable per run (default), hashed into the run profile; detectors read
   thresholds from the profile. Corpus + bench digest MUST stay unchanged with the default profile.
4. Analyst suppressions: "mark benign" on a finding (scope: this finding / this entity / this detector+entity, optional
   expiry, required reason), stored with audit (who = local analyst label or API key id, when, reason) in a new table;
   applied at read time and on future analyses (suppressed findings stay visible as suppressed, never deleted);
   workbench API endpoints + minimal React UI (button + reason dialog + "suppressed" filter) + Integrations API endpoints.
   Tests incl. expiry and audit trail.
5. JA3/JA3S pairs: populate `features.artifacts.ja3` with JA3+JA3S pairs from the persisted JA3 evidence so the B6
   corroboration path (shared Windows JA3 + C2 JA3S) actually fires; corpus case for it.
**You own:** `app/contracts/findings.py`, `app/detectors/**`, `config/detection-profiles/**`, finding/suppression
storage in `app/database/**` (new store + migration), `app/services/analysis.py` (findings wiring), detector modules
(threshold reads only), suppression routes in `app/web/app.py` + `app/api/routers/` (new router), the React findings
screen suppression UI, `app/pipeline/ja3.py` artifacts population, tests/corpus updates. **Do not edit:** LLM code, PDF
generator, lineage code (`pyshark_pass.py`/zeek uid plumbing belongs to the lineage package).
