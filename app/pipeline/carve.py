class CarveError(Exception):
    """Raised when HTTP payload carving fails."""


class CarveResults(list):
    """List of carved HTTP payload dicts carrying whether tshark timed out."""

    def __init__(self, iterable=(), *, timed_out: bool = False) -> None:
        super().__init__(iterable)
        self.timed_out = timed_out


def _decode_tshark_file_data(value: str | bytes) -> bytes:
    """Decode tshark field output for http.file_data into payload bytes.

    Tshark byte-array fields are commonly rendered as hexadecimal, sometimes
    colon-separated. Tests also feed plain text for readability, so fall back to
    UTF-8 bytes when the field is not valid hex.
    """
    if isinstance(value, bytes):
        return value

    compact = value.strip().replace(":", "").replace(" ", "")
    if compact:
        try:
            decoded = bytes.fromhex(compact)
        except ValueError:
            pass
        else:
            # bytes.fromhex ignores ASCII whitespace (\t, \n, \r, \x0b, \x0c);
            # checking the decoded length guarantees every char in compact was hex.
            if len(decoded) * 2 == len(compact):
                return decoded
    return value.encode("utf-8", "surrogateescape")


def carve_http_payloads(pcap_path: str, out_dir: str, phase=None) -> list[dict]:
    import hashlib
    import logging
    import pathlib
    import subprocess
    import threading

    from app import config as C
    from app.security.parser_exec import parser_command
    from app.utils.common import find_bin

    logger = logging.getLogger(__name__)

    pathlib.Path(out_dir).mkdir(parents=True, exist_ok=True)

    tshark_bin = find_bin("tshark", cfg_key="cfg_tshark_bin")
    if not tshark_bin:
        msg = "Tshark binary not found for carving."
        logger.warning(msg)
        if phase:
            phase.done("Tshark missing.")
        raise CarveError(msg)

    if phase and phase.should_skip():
        phase.done("HTTP carving skipped.")
        return []

    if phase:
        phase.set(5, "Running tshark…")
    cmd = [
        tshark_bin,
        "-n",
        "-r",
        pcap_path,
        "-Y",
        "http && http.file_data",
        "-T",
        "fields",
        "-e",
        "frame.time_epoch",
        "-e",
        "tcp.stream",
        "-e",
        "http.content_type",
        "-e",
        "http.content_length",
        "-e",
        "http.file_data",
        # Endpoints go last so the five leading columns keep their positions.
        # They let YARA matches on carved files be attributed to a host.
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "ipv6.src",
        "-e",
        "ipv6.dst",
    ]
    results: list[dict] = []
    processed = 0
    lines_read = 0
    skipped_early = False

    def _consume_line(raw_line: str) -> None:
        nonlocal processed, lines_read
        lines_read += 1
        line = raw_line.rstrip("\r\n")
        parts = line.split("\t")
        if len(parts) < 5:
            return
        ts, stream_id, ctype, clen, body = parts[:5]
        extra = parts[5:9] + [""] * 4
        # Tunnelled frames list several addresses comma-joined; the first is the outer header.
        src_ip = (extra[0] or extra[2]).split(",")[0].strip()
        dst_ip = (extra[1] or extra[3]).split(",")[0].strip()
        data_bytes = _decode_tshark_file_data(body)
        h = hashlib.sha256(data_bytes).hexdigest()
        fname = f"stream{stream_id}_{h[:10]}.bin"
        fpath = pathlib.Path(out_dir) / fname
        try:
            fpath.write_bytes(data_bytes)
        except OSError as e:
            logger.warning("Failed to write carved file %s: %s", fpath, e)
            return
        results.append(
            {
                "time": ts,
                "tcp_stream": stream_id,
                "content_type": ctype,
                "content_length": clen,
                "sha256": h,
                "path": str(fpath),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
            }
        )
        processed += 1
        if phase:
            # Total line count is unknown while streaming: capped monotone progression.
            phase.set(min(90, 10 + processed), f"Carved {processed}")

    def _consume_timeout_output(exc: subprocess.TimeoutExpired) -> None:
        if lines_read > 0 or not exc.output:
            return
        partial = exc.output.decode("utf-8", errors="surrogateescape") if isinstance(exc.output, bytes) else exc.output
        for raw_line in partial.splitlines(keepends=True):
            if not raw_line.endswith(("\n", "\r")):
                logger.debug("Discarding unterminated final carve fragment from timed-out output")
                continue
            if phase and phase.should_skip():
                break
            _consume_line(raw_line)

    # Read at call time (not import time) so config/monkeypatch changes apply.
    timeout_s = C.CARVE_TIMEOUT_SECONDS
    timed_out = threading.Event()

    try:
        # Stream stdout line by line instead of buffering every carved body in
        # RAM at once — this is a full-file tshark pass with no upfront size cap.
        # stderr is never read here: DEVNULL it so a chatty tshark can't fill the
        # OS pipe buffer and deadlock the stage.
        argv, env = parser_command(cmd)
        proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    except subprocess.TimeoutExpired as exc:
        timed_out.set()
        _consume_timeout_output(exc)
        proc = None
    except Exception as e:
        if phase:
            phase.done("tshark failed.")
        raise CarveError(f"tshark exec failed: {e}") from e

    if proc is not None:

        def _kill() -> None:
            timed_out.set()
            proc.kill()

        watchdog = threading.Timer(timeout_s, _kill)
        watchdog.daemon = True
        watchdog.start()

        unterminated_fragment: str | None = None
        try:
            for raw_line in proc.stdout:
                if phase and phase.should_skip():
                    skipped_early = True
                    break
                if not raw_line.endswith(("\n", "\r")):
                    # Hold an unterminated trailing fragment until we know tshark
                    # exited cleanly; if killed mid-line on timeout, discard it so
                    # a truncated body is never written or hashed as IOC evidence.
                    unterminated_fragment = (unterminated_fragment or "") + raw_line
                    continue
                if unterminated_fragment is not None:
                    raw_line = unterminated_fragment + raw_line
                    unterminated_fragment = None
                _consume_line(raw_line)
            if not skipped_early:
                # Watchdog is still armed here, so a child that closed stdout but
                # refuses to exit is killed rather than hanging the pool thread.
                proc.wait()
            if (
                unterminated_fragment is not None
                and not timed_out.is_set()
                and not skipped_early
                and proc.returncode in (0, None)
            ):
                _consume_line(unterminated_fragment)
            elif unterminated_fragment is not None:
                logger.debug("Discarding unterminated final carve fragment after interrupted tshark exit")
        except subprocess.TimeoutExpired as exc:
            timed_out.set()
            _consume_timeout_output(exc)
        finally:
            watchdog.cancel()
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:  # pragma: no cover - unkillable child / mocked wait
                    pass

    if timed_out.is_set():
        logger.warning(
            "tshark carve timed out after %ss; keeping %d carved payload(s)",
            timeout_s,
            len(results),
        )
        if phase:
            phase.done(f"tshark carve timed out (kept {len(results)} bodies).")
        return CarveResults(results, timed_out=True)

    if proc is not None and not skipped_early and proc.returncode not in (0, None) and not results:
        if phase:
            phase.done("tshark failed.")
        if proc.returncode == 127:
            raise CarveError("tshark exec failed: parser launcher could not start tshark (rc=127)")
        raise CarveError(f"tshark exited with code {proc.returncode} without carved payloads")

    if phase:
        if phase.should_skip():
            phase.done("HTTP carving skipped.")
        else:
            phase.done(f"Carved {len(results)} bodies.")
    return CarveResults(results, timed_out=False)
