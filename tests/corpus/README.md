# Known-answer detection corpus

This corpus measures the current detectors against synthetic, redistributable observations. It contains no real packet captures, traffic from users, credentials, or network calls. `scripts/make_corpus.py` generates Zeek JSON-lines logs and `flow_features.json` objects in the shape emitted by `parse_pcap_pyshark`. A fixed seed controls timings and generated names. Each case has `labels.yaml` with the expected finding identities and limitations; those labels are written from scenario intent, never copied from detector output.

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
| zeek_notice | note, source, destination | `analyze_notices` findings (medium and above; note text is not lowercased) |
| zeek_file_hash | preferred hash | `extract_file_hashes` preferred hash (sha256, else sha1, else md5) |
| http_ip_host | source, destination, host | `analyze_http` IP-literal Host rows |
| http_suspicious_ua | source, destination, user agent | `analyze_http` empty, tooling, or rare User-Agent rows |
| http_periodic_post | source, destination, URI | `analyze_http` periodic POST rows with score > 0.5 |
| http_basic_auth | source, destination, host | `analyze_http` cleartext Basic rows (username is not the identity) |

The harness loads Zeek logs with `load_zeek_any` using the runner's analysis and display caps, merges Zeek DNS into feature artifacts, and passes the resulting production-shape values through correlation and ATT&CK mapping to catch shape drift. TLS uses the Zeek `ssl.log` fallback with `pcap_path=None`, so certificate DER extraction, expiry calculations from DER, TShark, packet parsing, real Zeek output, and full pipeline performance are outside this corpus. JA3 and flow asymmetry run in the API job's post-analysis path rather than the core runner. The harness uses the same `extract_ja3_from_zeek_tables` call as the API job; this reads JA3S from `ssl.log`, but its `malware_ja3` summary currently counts only known standalone-malicious JA3 hashes. `ATTACKMapper` can corroborate a shared Windows JA3 with JA3S when a paired entry is supplied in `features.artifacts.ja3`; the runner does not currently populate that artifact from Zeek. The corpus therefore labels an unambiguous Trickbot JA3 as positive and checks a shared Windows JA3 with an ordinary non-C2 JA3S as benign. `conn.log` supplies connection context. `http.log`, `notice.log`, and `files.log` feed the detectors in the table. Info and low Zeek notices are kept on the analyzer result and are not findings. A benign file hash is a true positive for extraction. The exfil named-host rule is a shape check: one successful POST or PUT to a DNS hostname. It is not an authorization decision. Beacon long-window relief applies when the series spans at least six hours and the gap CV is at most 0.15; the scale is count/8 instead of count/20. A fixed short HTTPS timer is not penalised further, because that series is also a perfect C2 beacon and must stay at or above 0.7. The fast-flux stable-pool penalty applies when the second half of at least eight responses introduces almost no new addresses. The late-critical case tests detector access past 300 DNS/TLS rows and 260 flows; it does not test UI payload truncation.

## Add or change a case

1. Add a seeded scenario in `scripts/make_corpus.py` using `_case`. Use `.test` domains and synthetic or documentation addresses where practical, and record any address-scope caveat in `limitations`. Keep each `labels.yaml` expectation independent of the detector outcome and populate every detector key, including empty lists.
2. Regenerate with `PYTHONPATH=. python scripts/make_corpus.py`. Review the generated logs, labels, and file-size test. Run the report to inspect misses and false positives.
3. Deliberately update the ratchet with `PYTHONPATH=. python scripts/corpus_report.py --update-baseline` only after reviewing every changed label and metric. Inspect `git diff -- tests/corpus` and run the focused test, Ruff, and the full test suite. The test pins the fixture digest and case set so a changed corpus cannot silently inherit an old baseline.

An accuracy improvement can raise TP or lower FP while the test passes; a regression lowers precision or recall, increases FP or FN, or loses an already detected labelled identity. The baseline records current behavior, including misses and benign false positives. Do not weaken labels to make a gate pass.

## Changelog

- 2026-11-30: Added known-answer cases for Zeek notices, files.log hashes, and the four http.log detectors, plus held-out cases for the three tuned detectors. Beacon long-window relief (span ≥ 6h and gap CV ≤ 0.15 uses a count/8 scale) makes `low_and_slow_beacon` and `heldout_hourly_beacon` true positives. A fixed 20s–5min timer on ports 80/443 is not penalised: that series is also perfect C2, and the web-port tests require it to stay ≥ 0.7, so the two `polling_heartbeat` beacon false positives remain. Fast flux multiplies a recycled address pool (second-half novelty < 0.25 over at least 8 responses) by 0.25, independent of the name whitelist, which clears `noisy_cdn_dns` and `heldout_stable_dns_pool` without dropping `fast_flux` or `heldout_growing_flux`. Exfil multiplies one successful POST/PUT to a hostname by 0.25, which clears `backup_upload` and `heldout_named_upload` without dropping `high_volume_exfil` or `heldout_raw_upload`. The baseline digest, case list, and metrics were updated deliberately after that review.
- 2026-11-30: Replaced the shared Windows JA3 in `bad_cert_c2` and `late_critical_ioc` with the standalone-malicious Trickbot JA3, and added `benign/windows_update_tls` with the shared Windows JA3 and a synthetic ordinary JA3S. The corpus now has 13 cases; the two JA3 true positives, zero JA3 benign false positives, and all other detector metrics are unchanged. The baseline digest, case list, and observed JA3 identities were updated deliberately.
