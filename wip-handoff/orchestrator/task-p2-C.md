### Phase 2 — package P2-C (see the design doc §3 row "P2-C")
Additional orchestrator requirement: after derived JA3 rows/summary are persisted and both reopen and report
regeneration read them (design §2 / §4.9 prune-then-restore acceptance), re-enable pruning of per-run ZEEK dirs under
`PCAP_HUNTER_PRESERVE_SAVED_DATA=1` (Phase 0 left them retained in that mode — see `app/pipeline/runner.py` run-dir
pruning and the README retention text EN + zh-TW, which you may edit for that paragraph only). You may coordinate the
runner pruning edit with P2-B (it owns runner.py) by keeping it to the pruning function only.
