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
| http_periodic_post | source, destination, Host, case-sensitive URI | `analyze_http` periodic POST rows with score > 0.5 |
| http_basic_auth | source, destination, host | `analyze_http` cleartext Basic rows (username is not the identity) |

The harness loads Zeek logs with `load_zeek_any` using the runner's analysis and display caps, merges Zeek DNS into feature artifacts, and passes the resulting production-shape values through correlation and ATT&CK mapping to catch shape drift. TLS uses the Zeek `ssl.log` fallback with `pcap_path=None`, so certificate DER extraction, expiry calculations from DER, TShark, packet parsing, real Zeek output, and full pipeline performance are outside this corpus. JA3 and flow asymmetry run in the API job's post-analysis path rather than the core runner. The harness uses the same `extract_ja3_from_zeek_tables` call as the API job; this reads JA3S from `ssl.log`, but its `malware_ja3` summary currently counts only known standalone-malicious JA3 hashes. `ATTACKMapper` can corroborate a shared Windows JA3 with JA3S when a client hash has a matching server entry in `features.artifacts.ja3s_by_client`; the finalizer and corpus harness populate that artifact from Zeek JA3 evidence. The corpus labels an unambiguous Trickbot JA3 as positive and uses the shared Windows JA3 with ordinary and Cobalt Strike JA3S responses to check ATT&CK corroboration. `conn.log` supplies connection context. `http.log`, `notice.log`, and `files.log` feed the detectors in the table. Info and low Zeek notices are kept on the analyzer result and are not findings. A benign file hash is a true positive for extraction. The corpus profile uses the default thresholds. Flow asymmetry scores observed packet bytes. Known benign uploads can be handled with audited analyst suppressions in the findings view. The corpus measures raw detector output before suppressions.

Beacon long-window relief applies when the series spans at least six hours and the gap CV is at most 0.15. The scale is count/8 instead of count/20. Fixed short HTTPS timers retain their full evidence because both routine polling and C2 can have that shape. Fast flux records late novelty and address reuse as context. To discount a reused pool, it also requires either a consistent alias into recognized CDN infrastructure or a pool within the many-address threshold whose TTL is outside the low-TTL band. The late-critical case tests detector access past 300 DNS/TLS rows and 260 flows; it does not test UI payload truncation.

## Add or change a case

1. Add a seeded scenario in `scripts/make_corpus.py` using `_case`. Use `.test` domains and synthetic or documentation addresses where practical, and record any address-scope caveat in `limitations`. Keep each `labels.yaml` expectation independent of the detector outcome and populate every detector key, including empty lists.
2. Regenerate with `PYTHONPATH=. python scripts/make_corpus.py`. Review the generated logs, labels, and file-size test. Run the report to inspect misses and false positives.
3. Deliberately update the ratchet with `PYTHONPATH=. python scripts/corpus_report.py --update-baseline` only after reviewing every changed label and metric. Inspect `git diff -- tests/corpus` and run the focused test, Ruff, and the full test suite. The test pins the fixture digest and case set so a changed corpus cannot silently inherit an old baseline.

An accuracy improvement can raise TP or lower FP while the test passes; a regression lowers precision or recall, increases FP or FN, or loses an already detected labelled identity. The baseline records current behavior, including misses and benign false positives. Do not weaken labels to make a gate pass.

## Changelog

- 2026-11-30: Removed HTTP Host-based discounts after a capped parse of a reused TCP tuple missed exfiltration. The two benign backup controls now count as false positives before analyst suppressions. Exfiltration retains five true positives and zero misses, with precision 0.714 and recall 1.0. Every other metric and previous true-positive identity held.
- 2026-11-30: Added a held-out transfer sharing an address pair with a small approved request. Added Zeek request length and corrected the responder port in the benign upload controls. Exfiltration true positives rose from 4 to 5 across 33 cases. Every previous case, expected finding, and numeric gate held.
- 2026-11-30: Added four held-out cases and the synthetic approved-upload profile. Kept the backup observations and labels, and documented their approved endpoint pairs. Added CDN CNAME evidence to the existing low-TTL CDN control while preserving its address rotation. A 48 MB upload to an unapproved endpoint and two reused bare low-TTL pools now alert. The periodic POST identity includes Host and preserves URI case, so two streams through one proxy count separately. From 28 to 32 cases, fast-flux TP rose from 3 to 5, exfil TP from 3 to 4, and periodic POST TP from 2 to 4. All precision, recall, FP, FN, and prior true-positive gates held.

- 2026-11-30: Reworked the stable-pool and named-upload rules after review. Fast flux now discounts a quiet second half only when unique addresses are at most half the responses, which keeps `noisy_cdn_dns` and `heldout_stable_dns_pool` benign and adds `heldout_fixed_pool` (16 addresses, one pass, TTL 30) as a true positive. Exfil still clears one named-host upload at or below 100MB (`backup_upload`, `heldout_named_upload`) and adds `heldout_named_theft` (180MB, one hostname) as a true positive. `heldout_monitoring_http` labels scripted cleartext Basic checks so those HTTP findings stay expected while correlation keeps the host below high. The baseline digest, case list, and metrics were updated deliberately: fast_flux TP 2→3, exfil TP 2→3, http_ip_host TP 2→3, http_suspicious_ua TP 2→3, http_periodic_post TP 1→2, http_basic_auth TP 1→2. FP, FN, benign FP, and every previous true positive are unchanged. Beacon benign FP stays 2.
- 2026-11-30: Added known-answer cases for Zeek notices, files.log hashes, and the four http.log detectors, plus held-out cases for the three tuned detectors. Beacon long-window relief (span ≥ 6h and gap CV ≤ 0.15 uses a count/8 scale) makes `low_and_slow_beacon` and `heldout_hourly_beacon` true positives. A fixed 20s–5min timer on ports 80/443 is not penalised: that series is also perfect C2, and the web-port tests require it to stay ≥ 0.7, so the two `polling_heartbeat` beacon false positives remain. Fast flux multiplies a recycled address pool (second-half novelty < 0.25 over at least 8 responses) by 0.25, independent of the name whitelist, which clears `noisy_cdn_dns` and `heldout_stable_dns_pool` without dropping `fast_flux` or `heldout_growing_flux`. Exfil multiplies one successful POST/PUT to a hostname by 0.25, which clears `backup_upload` and `heldout_named_upload` without dropping `high_volume_exfil` or `heldout_raw_upload`. The baseline digest, case list, and metrics were updated deliberately after that review.
- 2026-11-30: Added `malicious/windows_ja3_c2` and checked T1071.001 corroboration alongside the ordinary Windows control. The merged corpus has 28 cases. All 13 detector metrics and the previously recorded true positives are unchanged from the detector branch baseline.

- 2026-11-30: Replaced the shared Windows JA3 in `bad_cert_c2` and `late_critical_ioc` with the standalone-malicious Trickbot JA3, and added `benign/windows_update_tls` with the shared Windows JA3 and a synthetic ordinary JA3S. The corpus now has 13 cases; the two JA3 true positives, zero JA3 benign false positives, and all other detector metrics are unchanged. The baseline digest, case list, and observed JA3 identities were updated deliberately.
