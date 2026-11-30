import gzip
import io
import os
from pathlib import Path

from app import config as C
from app.pipeline.progress import WARNING_JOB_DEADLINE, JobDeadline

WRAPPED_CARVE_HEADER = b"PCAP-HUNTER-CARVED\x00\x01"
WARNING_CARVE_TRUNCATED = "carve_truncated"


class CarveError(Exception):
    """Raised when HTTP payload carving fails."""


def _decode_tshark_file_data(value: str | bytes) -> bytes:
    """Decode tshark field output for http.file_data into payload bytes.

    Tshark byte-array fields are commonly rendered as hexadecimal, sometimes
    colon-separated. Tests also feed plain text for readability, so fall back to
    UTF-8 bytes when the field is not valid hex.
    """
    if isinstance(value, bytes):
        return value

    text = value.strip()
    compact = text.replace(":", "").replace(" ", "")
    if compact and len(compact) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in compact):
        try:
            return bytes.fromhex(compact)
        except ValueError:
            pass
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
) -> list[dict]:
    import hashlib
    import logging
    import pathlib
    import subprocess
    import threading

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
    if deadline is not None and deadline.expired():
        if warnings is not None and WARNING_JOB_DEADLINE not in warnings:
            warnings.append(WARNING_JOB_DEADLINE)
        if phase:
            phase.done("HTTP carving skipped: job deadline reached.")
        return []

    if phase:
        phase.set(5, "Running tshark…")
    cmd = [
        tshark_bin,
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
    try:
        # Stream stdout line by line instead of buffering every carved body in
        # RAM at once — this is a full-file tshark pass with no upfront size cap.
        # stderr is never read here: DEVNULL it so a chatty tshark can't fill the
        # OS pipe buffer and deadlock the stage.
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    except Exception as e:
        if phase:
            phase.done("tshark failed.")
        raise CarveError(f"tshark exec failed: {e}") from e

    # Read at call time (not import time) so config/monkeypatch changes apply.
    timeout_s = (
        min(C.CARVE_TIMEOUT_SECONDS, deadline.remaining_seconds()) if deadline is not None else C.CARVE_TIMEOUT_SECONDS
    )
    deadline_limited = deadline is not None and timeout_s < C.CARVE_TIMEOUT_SECONDS
    timed_out = threading.Event()

    def _kill() -> None:
        timed_out.set()
        proc.kill()

    watchdog = threading.Timer(timeout_s, _kill)
    watchdog.start()

    results = []
    stored: dict[str, pathlib.Path] = {}
    stored_bytes = 0
    truncated = False
    processed = 0
    skipped_early = False
    try:
        for line in proc.stdout:
            if phase and phase.should_skip():
                skipped_early = True
                break
            if len(results) >= C.CARVE_MAX_FILES:
                truncated = True
                skipped_early = True
                break
            line = line.rstrip("\n")
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            ts, stream_id, ctype, clen, body = parts[:5]
            extra = parts[5:9] + [""] * 4
            # Tunnelled frames list several addresses comma-joined; the first is the outer header.
            src_ip = (extra[0] or extra[2]).split(",")[0].strip()
            dst_ip = (extra[1] or extra[3]).split(",")[0].strip()
            data_bytes = _decode_tshark_file_data(body)
            if len(data_bytes) > C.CARVE_MAX_FILE_BYTES:
                truncated = True
                continue
            h = hashlib.sha256(data_bytes).hexdigest()
            fpath = stored.get(h)
            if fpath is None:
                if stored_bytes + len(data_bytes) > C.CARVE_MAX_TOTAL_BYTES:
                    truncated = True
                    continue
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
                    continue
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
        if not skipped_early:
            # Watchdog is still armed here, so a child that closed stdout but
            # refuses to exit is killed rather than hanging the pool thread.
            proc.wait()
    finally:
        watchdog.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    deadline_hit = timed_out.is_set() and deadline_limited
    if timed_out.is_set() and not deadline_hit:
        if phase:
            phase.done("tshark carve timed out.")
        raise CarveError(f"tshark carve timed out after {timeout_s}s")

    if deadline_hit and warnings is not None and WARNING_JOB_DEADLINE not in warnings:
        warnings.append(WARNING_JOB_DEADLINE)

    if truncated and warnings is not None and WARNING_CARVE_TRUNCATED not in warnings:
        warnings.append(WARNING_CARVE_TRUNCATED)

    if phase:
        if deadline_hit:
            phase.done("HTTP carving stopped: job deadline reached.")
        elif phase.should_skip():
            phase.done("HTTP carving skipped.")
        else:
            phase.done(f"Carved {len(results)} bodies{' (limit reached)' if truncated else ''}.")
    return results
