# Offline pipeline benchmark

The committed [host baseline](2026-11-30-host-baseline.json) profiles the headless `run_pipeline` path with deterministic synthetic captures. The generator writes a classic PCAP using Python's `struct` and a fixed seed. It includes DNS queries and replies with long random subdomains, TCP and UDP flows, IPv6 datagrams, TLS 1.2 handshakes with a synthetic certificate, HTTP responses with bodies, and a 60-second periodic beacon. All addresses are private or documentation-only. The capture files live in `~/.cache/pcap-hunter-bench/`, outside the repository.

The measured host reported `hw.model=Mac15,8`, `hw.ncpu=16`, and `hw.memsize=68719476736` (64 GiB) through `sysctl`. It used Python 3.13.0, TShark/Capinfos 4.6.8, and Zeek 8.2.2. Each capture was benchmarked repeatedly after generation in the same process, so the first and later runs can have different filesystem cache conditions. The JSON keeps every run; the table below uses medians and the maximum RSS reading.

| Capture | Runs | Packets | Parsed flows | Median wall time | Max RSS | Median stored evidence |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 MiB | 3 | 10,827 | 813 | 1.03 s | 113.8 MiB | 0.08 MiB |
| 100 MiB | 3 | 98,047 | 813 | 3.79 s | 137.7 MiB | 0.34 MiB |
| 1 GiB | 1 | 993,504 | 813 | 21.57 s | 204.9 MiB | 0.61 MiB |

All runs completed without pipeline warnings. The 1 GiB run reached the default 200,000-packet parsing cap; its 813 flow count covers that parsed prefix, while Zeek, TLS extraction, and HTTP carving read the full capture. Its digest matching the 100 MiB run therefore shows equal recorded detections under this profile, not full packet-level coverage of the 1 GiB file. The three 100 MiB wall times ranged from 3.75 s to 4.45 s, so use these as a host reference rather than a precise speed target.

```bash
PYTHONPATH=. /path/to/python scripts/bench_pipeline.py \
  --size 10MB 100MB --runs 3 \
  --out /tmp/pcap-hunter-bench-baseline.json

PYTHONPATH=. /path/to/python scripts/bench_pipeline.py \
  --size 10MB 100MB --runs 3 \
  --compare docs/benchmarks/2026-11-30-host-baseline.json \
  --out /tmp/pcap-hunter-bench-current.json
```

`--size 1GB --large-runs 1` adds a single larger trial. `--capture path.pcap` benchmarks an existing capture. `--packet-limit 0` removes the parser's default 200,000-packet cap. MB and GB labels use binary multiples: 10 MiB, 100 MiB, and 1 GiB. The JSON records file hashes, effective parser limits, packet and parsed-flow counts, each run's timings, child CPU, subprocess launches, peak RSS, stored-evidence size, warnings, and a detection digest. Phase times overlap when the runner executes stages concurrently, so they do not sum to total wall time.

Current runs use the pipeline’s stage timer to populate `capture_metrics.perf`.
The versioned block records stage wall time, child CPU, RSS high-water marks,
input/output bytes where available, and partial flags. Child CPU covers a
process-wide interval. When subprocess work overlaps, use the parallel group
measurement for aggregate CPU and treat per-stage CPU as unavailable. RSS is
the process/child high-water mark and can carry over from earlier work. The
benchmark reads this block and falls back to progress events for timings that
are absent. The historical JSON above predates these persisted measurements.

The fused TShark path shares a read when TLS needs deep extraction and HTTP carving is enabled. When Zeek provides sufficient certificate evidence, TLS uses Zeek and skips that TShark extraction. The digest is the parity check for these changes.

The digest hashes sorted, normalized DNS detections and alerts, the top beacon rows, TLS certificate alerts, JA3 matches available through Zeek, carved content hashes, and offline correlations. Temporary file paths and timing are excluded. A repeated run must produce the same digest. `--compare` prints total and per-stage timing changes and fails when the input/profile or digest changes. The same capture hash and effective packet limit are required for a fair comparison.

The stored-evidence size mirrors the repository's strict gzip-compressed JSON fields, including persisted correlations and attack timeline, plus the worker's bounded Zeek tables. It excludes SQLite row and index overhead, IOC rows, provenance metadata, and evidence snapshot tables. Without optional `psutil`, peak RSS is the OS `ru_maxrss` high-water mark of the harness or its largest child, not the simultaneous process-tree sum; its per-run values can carry over from earlier runs in the same process. Child CPU is the difference in `RUSAGE_CHILDREN` for each run. The benchmark calls the pipeline directly. Its measurements exclude Docker startup, capture snapshot staging and transfer, queueing, persistence transactions, PTR, OSINT, YARA, LLM synthesis, frontend rendering and network latency.

This is a **macOS host baseline**, not a Docker or shipped-image result. The host tools and versions are recorded in JSON; the pinned image uses different native versions. Zeek 8.2.2 on this host writes an `ssl.log` without JA3 fields, so the JA3 match digest component is empty even though TShark can derive a fingerprint from the generated ClientHello. Do not interpret the empty component as proof that the TLS traffic lacks JA3 data.
