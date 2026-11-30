# Known-answer detection corpus

This corpus measures seven current detectors against synthetic, redistributable observations. It contains no real packet captures, traffic from users, credentials, or network calls. `scripts/make_corpus.py` generates Zeek JSON-lines logs and `flow_features.json` objects in the shape emitted by `parse_pcap_pyshark`. A fixed seed controls timings and generated names. Each case has `labels.yaml` with the expected finding identities and limitations; those labels are written from scenario intent, never copied from detector output.

Run from the repository root with the supported Python environment:

```bash
PYTHONPATH=. python scripts/corpus_report.py
PYTHONPATH=. python -m pytest tests/test_corpus_detection.py -q -p no:cacheprovider
```

The report shows finding-level TP, FP, FN, precision, recall, and the number of false positives in benign cases. A finding is identified by detector and case plus domain or endpoint fields listed below; repeated packets for one identity count once. Precision is `TP / (TP + FP)` and recall is `TP / (TP + FN)`; a zero denominator is reported as 1.0. These are corpus measurements, not field accuracy estimates or calibrated probabilities.

| Detector | Finding identity | Current decision read by harness |
| --- | --- | --- |
| beacon | source, destination, destination port | `rank_beaconing(..., top_n=20)` score > 0.5, the correlation consumer gate |
| dga | full queried domain | `analyze_dns` result with `is_dga` |
| dns_tunnel | registrable base domain | `analyze_dns` result with `is_tunneling` |
| fast_flux | queried domain | `analyze_dns` result with `is_fast_flux` |
| tls_cert_alerts | server IP, alert type | `certificate_alerts_from_analysis(analyze_certificates(...))` |
| ja3_malware | source, destination, JA3 hash | `extract_ja3_from_zeek_tables` malware rows |
| exfil | sender, destination | `detect_flow_asymmetry` result with `is_suspicious` |

The harness loads Zeek logs with `load_zeek_any` using the runner's analysis and display caps, merges Zeek DNS into feature artifacts, and passes the resulting production-shape values through correlation and ATT&CK mapping to catch shape drift. TLS uses the Zeek `ssl.log` fallback with `pcap_path=None`, so certificate DER extraction, expiry calculations from DER, TShark, packet parsing, real Zeek output, and full pipeline performance are outside this corpus. JA3 and flow asymmetry run in the API job's post-analysis path rather than the core runner. `conn.log` and `http.log` supply context but have no current detector in this table. The late-critical case tests detector access past 300 DNS/TLS rows and 260 flows; it does not test UI payload truncation.

## Add or change a case

1. Add a seeded scenario in `scripts/make_corpus.py` using `_case`. Use `.test` domains and synthetic or documentation addresses where practical, and record any address-scope caveat in `limitations`. Keep each `labels.yaml` expectation independent of the detector outcome and populate every detector key, including empty lists.
2. Regenerate with `PYTHONPATH=. python scripts/make_corpus.py`. Review the generated logs, labels, and file-size test. Run the report to inspect misses and false positives.
3. Deliberately update the ratchet with `PYTHONPATH=. python scripts/corpus_report.py --update-baseline` only after reviewing every changed label and metric. Inspect `git diff -- tests/corpus` and run the focused test, Ruff, and the full test suite. The test pins the fixture digest and case set so a changed corpus cannot silently inherit an old baseline.

An accuracy improvement can raise TP or lower FP while the test passes; a regression lowers precision or recall, increases FP or FN, or loses an already detected labelled identity. The baseline records current behavior, including misses and benign false positives. Do not weaken labels to make a gate pass.
