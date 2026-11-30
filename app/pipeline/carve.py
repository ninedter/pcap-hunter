import gzip
import io
import os
from pathlib import Path

from app import config as C
from app.pipeline.progress import WARNING_JOB_DEADLINE, JobDeadline

WRAPPED_CARVE_HEADER = b"PCAP-HUNTER-CARVED\x00\x01"
WARNING_CARVE_TRUNCATED = "carve_truncated"
_MAX_CARVE_METADATA_CHARS = 4096


def _bounded_tshark_lines(stdout, max_chars: int):
    """Yield complete lines using bounded reads, draining lines above the cap."""
    while chunk := stdout.readline(max_chars + 1):
        if len(chunk) > max_chars:
            while chunk and not chunk.endswith(("\n", "\r")):
                chunk = stdout.readline(max_chars + 1)
            yield None
        else:
            yield chunk


class CarveError(Exception):
    """Raised when HTTP payload carving fails."""


class CarveResults(list):
    """List of carved HTTP payload dicts carrying whether tshark timed out."""

    def __init__(self, iterable=(), *, timed_out: bool = False, deadline_hit: bool = False) -> None:
        super().__init__(iterable)
        self.timed_out = timed_out
        self.deadline_hit = deadline_hit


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


def read_carved(path: str | Path) -> bytes:
    """Read wrapped carved bytes, with compatibility for older raw files."""
    source = Path(path)
    if not source.name.endswith(".carved.gz"):
        return source.read_bytes()
    if source.stat().st_size > C.CARVE_MAX_FILE_BYTES + 1024**2:
        raise ValueError("Wrapped carved payload exceeds the stored-file limit")
    data = source.read_bytes()
    if not data.startswith(WRAPPED_CARVE_HEADER):
        raise ValueError("Wrapped carved payload has an invalid header")
    with gzip.GzipFile(fileobj=io.BytesIO(data[len(WRAPPED_CARVE_HEADER) :])) as wrapped:
        original = wrapped.read(C.CARVE_MAX_FILE_BYTES + 1)
    if len(original) > C.CARVE_MAX_FILE_BYTES:
        raise ValueError("Wrapped carved payload exceeds the per-file limit")
    return original


def carve_http_payloads(
    pcap_path: str,
    out_dir: str,
    phase=None,
    warnings: list[str] | None = None,
    deadline: JobDeadline | None = None,
) -> CarveResults:
    import hashlib
    import logging
    import pathlib
    import subprocess
    import threading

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
        return CarveResults()
    if deadline is not None and deadline.expired():
        if warnings is not None and WARNING_JOB_DEADLINE not in warnings:
            warnings.append(WARNING_JOB_DEADLINE)
        if phase:
            phase.done("HTTP carving skipped: job deadline reached.")
        return CarveResults(deadline_hit=True)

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
    stored: dict[str, pathlib.Path] = {}
    stored_bytes = 0
    truncated = False
    processed = 0
    lines_read = 0
    skipped_early = False

    def _consume_line(raw_line: str) -> None:
        nonlocal processed, lines_read, stored_bytes, truncated
        lines_read += 1
        if len(results) >= C.CARVE_MAX_FILES:
            truncated = True
            return
        line_end = len(raw_line)
        while line_end and raw_line[line_end - 1] in "\r\n":
            line_end -= 1
        cursor = 0
        for _ in range(4):
            end = raw_line.find("\t", cursor, line_end)
            if end < 0:
                return
            if end - cursor > _MAX_CARVE_METADATA_CHARS:
                truncated = True
                return
            cursor = end + 1
        body_end = raw_line.find("\t", cursor, line_end)
        if body_end < 0:
            body_end = line_end
        separators = raw_line.count(":", cursor, body_end) + raw_line.count(" ", cursor, body_end)
        if body_end - cursor - separators > 2 * C.CARVE_MAX_FILE_BYTES or separators > C.CARVE_MAX_FILE_BYTES:
            truncated = True
            return
        line = raw_line[:line_end]
        parts = line.split("\t", 8)
        ts, stream_id, ctype, clen, body = parts[:5]
        extra = parts[5:9] + [""] * 4
        if any(len(field) > _MAX_CARVE_METADATA_CHARS for field in extra[:4]):
            truncated = True
            return
        # Tunnelled frames list several addresses comma-joined; the first is the outer header.
        src_ip = (extra[0] or extra[2]).split(",")[0].strip()
        dst_ip = (extra[1] or extra[3]).split(",")[0].strip()
        data_bytes = _decode_tshark_file_data(body)
        if len(data_bytes) > C.CARVE_MAX_FILE_BYTES:
            truncated = True
            return
        h = hashlib.sha256(data_bytes).hexdigest()
        fpath = stored.get(h)
        if fpath is None:
            if stored_bytes + len(data_bytes) > C.CARVE_MAX_TOTAL_BYTES:
                truncated = True
                return
            fpath = pathlib.Path(out_dir) / f"{h}.carved.gz"
            created_here = False
            try:
                descriptor = os.open(fpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
                created_here = True
                with os.fdopen(descriptor, "wb") as output:
                    output.write(WRAPPED_CARVE_HEADER)
                    output.write(gzip.compress(data_bytes, mtime=0))
                    os.fchmod(output.fileno(), 0o400)
            except OSError as e:
                if created_here:
                    fpath.unlink(missing_ok=True)
                logger.warning("Failed to write carved file %s: %s", fpath, e)
                return
            stored[h] = fpath
            stored_bytes += len(data_bytes)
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
    timeout_s = (
        min(C.CARVE_TIMEOUT_SECONDS, deadline.remaining_seconds()) if deadline is not None else C.CARVE_TIMEOUT_SECONDS
    )
    deadline_limited = deadline is not None and timeout_s < C.CARVE_TIMEOUT_SECONDS
    timed_out = threading.Event()

    try:
        # Read complete lines with a cap so a single HTTP body cannot force an
        # unbounded allocation before the per-file limit is checked.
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
        max_line_chars = 3 * C.CARVE_MAX_FILE_BYTES + 8 * _MAX_CARVE_METADATA_CHARS + 10
        try:
            for raw_line in _bounded_tshark_lines(proc.stdout, max_line_chars):
                if phase and phase.should_skip():
                    skipped_early = True
                    break
                if len(results) >= C.CARVE_MAX_FILES:
                    truncated = True
                    skipped_early = True
                    break
                if raw_line is None:
                    lines_read += 1
                    truncated = True
                    continue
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

    deadline_hit = deadline is not None and (deadline.expired() or (timed_out.is_set() and deadline_limited))
    if deadline_hit and warnings is not None and WARNING_JOB_DEADLINE not in warnings:
        warnings.append(WARNING_JOB_DEADLINE)
    if truncated and warnings is not None and WARNING_CARVE_TRUNCATED not in warnings:
        warnings.append(WARNING_CARVE_TRUNCATED)

    if timed_out.is_set():
        logger.warning(
            "tshark carve timed out after %ss; keeping %d carved payload(s)",
            timeout_s,
            len(results),
        )
        if phase:
            phase.done(
                f"HTTP carving stopped: job deadline reached (kept {len(results)} bodies)."
                if deadline_hit
                else f"tshark carve timed out (kept {len(results)} bodies)."
            )
        return CarveResults(results, timed_out=True, deadline_hit=deadline_hit)

    if proc is not None and not skipped_early and proc.returncode not in (0, None) and not results:
        if phase:
            phase.done("tshark failed.")
        if proc.returncode == 127:
            raise CarveError("tshark exec failed: parser launcher could not start tshark (rc=127)")
        raise CarveError(f"tshark exited with code {proc.returncode} without carved payloads")

    if phase:
        if deadline_hit:
            phase.done("HTTP carving stopped: job deadline reached.")
        elif phase.should_skip():
            phase.done("HTTP carving skipped.")
        else:
            phase.done(f"Carved {len(results)} bodies{' (limit reached)' if truncated else ''}.")
    return CarveResults(results, timed_out=False, deadline_hit=deadline_hit)
