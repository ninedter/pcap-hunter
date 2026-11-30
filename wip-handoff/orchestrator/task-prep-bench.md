### Phase 5 prep — benchmark harness + detection digest (PERF §4)

Plan Phase 5 first bullet: "Instrumentation + benchmark harness FIRST … `scripts/bench_pipeline.py` with seeded
10 MB/100 MB/1 GB fixtures and a detection digest that must stay unchanged." The `StageTimer` persisted in
`capture_metrics["perf"]` will be done later in Phase 5 proper (it edits the runner) — you build the harness now.
- `scripts/make_bench_capture.py`: deterministic, seeded synthetic PCAP generator (pure-Python `struct` pcap writer
  for speed; scapy is a dev dep but too slow for 1 GB) producing realistic mixes: many TCP/UDP flows, DNS
  queries/responses (incl. some long/random subdomains), TLS ClientHello/ServerHello+certificate records (so TLS/JA3
  stages have work), HTTP requests/responses with bodies (so carving has work), a periodic beacon, IPv6 flows.
  Sizes by flag: `--size 10MB|100MB|1GB`. Output to a cache dir outside the repo by default
  (`~/.cache/pcap-hunter-bench/`), never commit large files.
- `scripts/bench_pipeline.py`: runs the headless pipeline (`app/pipeline/runner.py::run_pipeline` with
  `PipelineOptions`; read how the worker in `app/api/queue.py` calls it for a realistic profile; offline: no OSINT/LLM)
  N times per size, recording wall time total and per stage (use whatever timing the runner/progress adapter exposes;
  otherwise wrap stage functions via the progress callbacks without editing app code), child CPU
  (`resource.getrusage(RUSAGE_CHILDREN)`), peak RSS of the process tree (sample with psutil if installed, else
  `ru_maxrss`), input bytes/packets/flows, subprocess count, stored evidence size (serialize the result as the
  repository would). Emit JSON (`--out`) + a markdown table. Also compute a **detection digest**: a stable SHA-256 over
  the sorted, normalized detection outputs (DNS findings, beacon ranking top-N, TLS alerts, JA3 matches, carved hashes,
  correlations) so performance work can prove "same detections". Include `--compare baseline.json` to diff timings and
  fail if the digest changed.
- `tests/test_bench_harness.py`: fast smoke test on `tests/fixtures/tiny.pcap` (or a 1 MB generated capture) that the
  harness runs, emits the schema, and the digest is stable across two runs; skip if tshark/zeek missing.
- Run it on this host for 10 MB and 100 MB (3 runs each; 1 GB once if it completes in < 20 min) and commit the
  baseline as `docs/benchmarks/2026-11-30-host-baseline.json` + `docs/benchmarks/README.md` (method, hardware from
  `sysctl hw.model hw.ncpu hw.memsize`, tool versions, caveat: host not Docker). New files only.
