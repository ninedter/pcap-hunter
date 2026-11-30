### Phase 4 prep — known-answer detection corpus with precision/recall measurement (DET-8)

Plan Phase 4 item 3: "Known-answer corpus `tests/corpus/{benign,malicious}/<case>/` (Zeek JSON fixtures +
`labels.yaml`) with per-detector precision/recall/benign-FP gates. Required before any further threshold tuning."
- Study how detectors consume data: `app/pipeline/runner.py` (how Zeek logs become DataFrames / analyzer inputs),
  `app/pipeline/{dns_analysis,beacon,tls_certs,ja3}.py`, flow features (`app/pipeline/pyshark_pass.py` output shape),
  `app/analysis/{correlation,flow_analysis}.py`, `app/threat_intel/attack_mapping.py`, and the shape tests
  `tests/test_correlation_stage_shapes.py`, `tests/test_runner_zeek_coverage.py`. Use verbatim production shapes.
- Create a deterministic, redistributable synthetic corpus generator `scripts/make_corpus.py` (seeded; no real
  captures, no PII) producing `tests/corpus/benign/<case>/` and `tests/corpus/malicious/<case>/` with Zeek JSON logs
  (`conn.log`, `dns.log`, `ssl.log`, `http.log`, … as needed) and/or flow-feature JSON, plus `labels.yaml` listing the
  expected observations per detector (e.g. `beacon: [{src, dst, port}]`, `dga: [domain…]`, `dns_tunnel`, `fast_flux`,
  `tls_cert_alerts`, `ja3_malware`, `exfil`), and known limitations. Cases (at least): benign polling/heartbeat (NTP,
  telemetry, update checks), benign backups/large uploads, noisy CDN DNS, benign IPv6 traffic, jittered C2 beacon,
  low-and-slow beacon, DGA burst, DNS tunnel (long TXT/NULL subdomains), fast-flux domain, self-signed/expired cert
  C2, high-volume exfil, and a deliberately late critical IOC beyond the first 100/250 rows (the payload-truncation
  case from the 2026-10 research). Commit the generated fixtures (keep total size small, < 5 MB).
- Create `tests/corpus/harness.py` that runs the CURRENT detector functions over each case (the same functions the
  runner calls, with production-shape inputs) and computes per-detector TP/FP/FN, precision, recall and benign-FP
  count; and `tests/test_corpus_detection.py` with ratchet gates set to the CURRENT measured values (so the suite
  passes today and any regression fails), storing the baseline in `tests/corpus/baseline.json`. Also a
  `scripts/corpus_report.py` that prints the table. Document everything in `tests/corpus/README.md` (how to add a
  case, how to update the baseline deliberately).
- Report the measured table in your `.agent-report.md`: it is the evidence Phase 4 will use for tuning.
- PyYAML is available. New files only (you may not edit detector code — if a detector can't be driven without editing
  app code, record that as a finding).
