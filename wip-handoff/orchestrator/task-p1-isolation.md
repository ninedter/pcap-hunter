### Phase 1 — package A "parser isolation & secrets": SEC-1A, SEC-6

Read SEC-1 and SEC-6 in "Security & reliability (beyond Phase 0)" and the Phase 1 bullets/acceptance in the plan.

1. **SEC-1A — scrubbed environment + resource limits on every parser subprocess.** Today the packet-parser
   subprocesses inherit the full environment (`app/pipeline/zeek.py`, `carve.py`, `pyshark_pass.py`,
   `tls_certs.py` (two call sites), `pcap_count.py` (two), `capture.py`, and the version probe in
   `app/agents/provenance.py`), so a dissector bug exposes `PCAP_HUNTER_API_KEY`, provider keys, etc.
   - Add one module (e.g. `app/security/parser_exec.py`) that builds an **allowlisted** environment (PATH, LANG/LC_*,
     TZ, TMPDIR, HOME pointed at a scratch dir, plus whatever Zeek/TShark genuinely need such as `ZEEKPATH`,
     `ZEEK_PLUGIN_PATH`, `WIRESHARK_CONFIG_DIR`/`XDG_CONFIG_HOME` — check `docker/verify_runtime.py`, the Dockerfile and
     `app/pipeline/zeek.py` for the variables actually used) — never a denylist.
   - Apply rlimits WITHOUT `preexec_fn` (it is unsafe in the multi-threaded uvicorn/worker processes): wrap the
     command with a tiny launcher, e.g. `[sys.executable, "-I", "-m", "app.security.rlimit_exec", "--as", N,
     "--fsize", N, "--nofile", N, "--core", "0", "--", *cmd]`, which sets `resource.setrlimit` and `os.execvp`s.
     Limits are named constants in `app/config.py` with env overrides; on platforms where a limit is unsupported
     (macOS RLIMIT_AS) skip that limit, don't fail. Keep existing timeouts/stdout handling unchanged.
   - Do not apply it to `app/llm/subscription_cli.py` (that CLI needs the user's login environment).
   - Tests: (a) a real subprocess launched through the helper with `PCAP_HUNTER_API_KEY`, `VT_KEY`,
     `ANTHROPIC_API_KEY` set in the parent sees none of them (this is the plan's acceptance test — also add the
     same check to `tests/acceptance/native_runtime.py` or a new acceptance script so CI runs it in the image);
     (b) the launcher applies `RLIMIT_CORE=0` / `RLIMIT_NOFILE` (read back via a child printing
     `resource.getrlimit`); (c) each pipeline call site uses the helper (patch `subprocess.run/Popen` and inspect
     `env=` and argv). Run the existing e2e tests (tshark/zeek are on this host) to prove parsing still works.
2. **Config key out of the shared home volume.** `ConfigManager` (`app/utils/config_manager.py`) stores the
   Fernet key next to the config (`<config>.key`) unless `PCAP_HUNTER_CONFIG_KEY_FILE` is set, and in Docker both
   live in the `pcap-hunter-home` volume (`docker-compose.yml`). Add a separate named volume for the key (mounted
   only into the UI and API services, e.g. at `/home/runner/.pcap-hunter-keys` or `/var/lib/pcap-hunter-keys` with
   correct uid 1000 ownership — check the Dockerfile's user and create the mount point in the runtime stage if
   needed, without touching the early Zeek/TShark build stages), set `PCAP_HUNTER_CONFIG_KEY_FILE` to it, and
   **migrate existing installs**: if the configured key file is missing but the legacy `<config>.key` exists,
   copy it atomically (0600) to the new path, verify it decrypts, then remove the old one. Never generate a fresh
   key while an old one exists (that would make saved secrets unreadable). Tests for: fresh install, migration,
   both present, unreadable new location (fails closed with a clear error, does not silently regenerate).
   Update the README sections (EN + `docs/zh-TW/README.md`, Taiwan wording) on backing up the key.
3. **SEC-6 — `cfg_zeek_bin` / `cfg_tshark_bin` accepted but ignored by v3.** The v3 settings API
   (`app/web/app.py` / `app/web/state.py` settings validation) accepts these keys but v3 workers ignore them, while
   the legacy UI honours them. Make the v3 settings endpoint reject or drop them explicitly (document which), and
   make sure no v3 code path passes a user-supplied binary path to a subprocess. Test it.

**You own:** new `app/security/parser_exec.py` + `app/security/rlimit_exec.py`, the subprocess call sites listed
above (only the lines that launch processes), `app/agents/provenance.py` (probe only), `app/utils/config_manager.py`
(key path/migration), `docker-compose.yml` (key volume), `Dockerfile` runtime stage (mount point only),
`app/config.py` (new constants), settings validation for SEC-6, README key-backup sections, `tests/acceptance/`.
**Do not edit:** `app/api/queue.py`, `app/pipeline/runner.py`, `app/pipeline/osint.py`, `app/pipeline/yara_scan.py`,
upload handling in `app/web/app.py`, `app/reports/*`, `app/api/gc.py`, frontend files.
