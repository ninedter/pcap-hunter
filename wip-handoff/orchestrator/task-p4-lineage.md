### Phase 4 — package "evidence lineage + packet drill-down" (DET-1; 2026-10 research item 6)

1. Carry Zeek `uid`s end-to-end: conn/dns/http/ssl/files/notice rows already have them — keep them on every derived
   record (beacon rows, DNS detections, TLS alerts, JA3 rows, HTTP/notice/file findings, flow features where Zeek conn
   matches), and add frame numbers / first-last timestamps from the TShark field pass (`app/pipeline/pyshark_pass.py`:
   add `frame.number` to the extracted fields and keep min/max frame per flow within the existing sample caps).
2. Build `EvidenceRef {source, uid, frames, t0, t1, src, dst}` records (the contract lives in
   `app/contracts/findings.py`, created by the concurrent registry package — coordinate: if it hasn't landed when you
   start, define it there yourself with exactly those fields and tell the orchestrator) and attach them to detections.
3. Copy-ready filters in the UI: for any finding/evidence row, show `tshark -r <capture> -Y '<display filter>'`
   (ip/port/time-window, or `frame.number in {…}`) and `zeek-cut`/`jq` one-liners for the uid; plus a bounded
   "export supporting PCAP" endpoint that runs `tshark -r … -Y … -w …` through the Phase 1 parser launcher (env scrub,
   rlimits, -n), capped in packets/bytes, returning a pcapng download with a manifest (filter, capture sha256, counts).
   Workbench + Integrations API routes, React UI (copy buttons + download), tests incl. path traversal / filter injection
   (build filters from validated fields only — never interpolate free text).
4. Corpus/bench: digest must stay unchanged (lineage is metadata); add tests that uids/frames survive save/reopen.
**You own:** `app/pipeline/pyshark_pass.py` (frame fields), uid propagation in detector outputs, `app/services/lineage.py`
(new), the export route(s), React evidence/finding drill-down UI, tests. **Do not edit:** registry/profile/suppression
code (other package), LLM code.
