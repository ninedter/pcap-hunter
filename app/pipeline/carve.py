import gzip
import io
import logging
import os
import re
import tempfile
from pathlib import Path

from app import config as C
from app.pipeline.progress import WARNING_JOB_DEADLINE, JobDeadline

logger = logging.getLogger(__name__)

WRAPPED_CARVE_HEADER = b"PCAP-HUNTER-CARVED\x00\x01"
WARNING_CARVE_TRUNCATED = "carve_truncated"
_MAX_CARVE_METADATA_CHARS = 4096
_CARVE_DECODE_CHUNK_CHARS = 1024 * 1024
_HEX_BODY_CHARS = re.compile(r"[0-9A-Fa-f: ]*\Z")


class _CarveSizeExceeded(Exception):
    """An accepted field decoded past the configured per-file byte cap."""


def _body_is_hex(raw_line: str, start: int, end: int, digits: int) -> bool:
    """Check tshark's hex form in bounded slices without copying the whole body."""
    if not digits or digits % 2:
        return False
    for offset in range(start, end, _CARVE_DECODE_CHUNK_CHARS):
        if _HEX_BODY_CHARS.fullmatch(raw_line[offset : min(end, offset + _CARVE_DECODE_CHUNK_CHARS)]) is None:
            return False
    return True


def _carve_body_chunks(raw_line: str, start: int, end: int, *, hex_body: bool):
    """Yield decoded body bytes from roughly 1 MiB encoded slices."""
    carry = ""
    for offset in range(start, end, _CARVE_DECODE_CHUNK_CHARS):
        chunk = raw_line[offset : min(end, offset + _CARVE_DECODE_CHUNK_CHARS)]
        if not hex_body:
            yield chunk.encode("utf-8", "surrogateescape")
            continue
        compact = carry + chunk.replace(":", "").replace(" ", "")
        carry = compact[-1] if len(compact) % 2 else ""
        if carry:
            compact = compact[:-1]
        if compact:
            yield bytes.fromhex(compact)
    if carry:
        raise ValueError("Odd-length hex body after validation")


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
    """Carved payloads with completion status for the capture scan."""

    def __init__(
        self, iterable=(), *, timed_out: bool = False, deadline_hit: bool = False, scan_complete: bool = False
    ) -> None:
        super().__init__(iterable)
        self.timed_out = timed_out
        self.deadline_hit = deadline_hit
        self.scan_complete = scan_complete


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


class CarveAccumulator:
    """Stream tshark carve lines into wrapped files and a manifest."""

    def __init__(self, out_dir: str, phase=None) -> None:
        self.out_dir = out_dir
        self.phase = phase
        self.results: list[dict] = []
        self.stored: dict[str, Path] = {}
        self.stored_bytes = 0
        self.truncated = False
        self.processed = 0
        self.lines_read = 0

    def consume_line(self, raw_line: str) -> None:
        """Ingest one standalone carve line (tab-separated, unquoted)."""
        self.lines_read += 1
        if len(self.results) >= C.CARVE_MAX_FILES:
            self.truncated = True
            return
        line_end = len(raw_line)
        while line_end and raw_line[line_end - 1] in "\r\n":
            line_end -= 1
        cursor = 0
        metadata_bounds = []
        for _ in range(4):
            end = raw_line.find("\t", cursor, line_end)
            if end < 0:
                return
            if end - cursor > _MAX_CARVE_METADATA_CHARS:
                self.truncated = True
                return
            metadata_bounds.append((cursor, end))
            cursor = end + 1
        body_end = raw_line.find("\t", cursor, line_end)
        if body_end < 0:
            body_end = line_end
        metadata = tuple(raw_line[start:end] for start, end in metadata_bounds)
        extra = [""] * 4
        if body_end < line_end:
            extra_cursor = body_end + 1
            for index in range(4):
                end = raw_line.find("\t", extra_cursor, line_end) if index < 3 else -1
                if end < 0:
                    end = line_end
                if end - extra_cursor > _MAX_CARVE_METADATA_CHARS:
                    self.truncated = True
                    return
                extra[index] = raw_line[extra_cursor:end]
                if end == line_end:
                    break
                extra_cursor = end + 1
        self.consume_body(raw_line, cursor, body_end, metadata, extra)

    def consume_body(
        self,
        raw_line: str,
        start: int,
        end: int,
        metadata: tuple[str, ...],
        endpoints: list[str],
    ) -> None:
        """Carve each byte-field occurrence, retaining only unambiguous metadata."""
        occurrences = raw_line.count(",", start, end) + 1
        if occurrences == 1:
            self._write_body(raw_line, start, end, metadata, endpoints)
            return

        # Older producers can expose literal text. A comma there is data, while
        # TShark byte-field occurrences contain only hexadecimal digits and separators.
        if re.compile(r"[^0-9A-Fa-f:, ]").search(raw_line, start, end):
            self._write_body(raw_line, start, end, metadata, endpoints)
            return

        ts, stream, media_type, length = metadata
        if "," in stream:
            stream = ""
        types = media_type.split(",")
        lengths = length.split(",")
        types_aligned = len(types) == occurrences and all(
            re.fullmatch(r"[\w.+-]+/[\w.+-]+", item.strip()) for item in types
        )
        lengths_aligned = len(lengths) == occurrences and all(item.isdecimal() for item in lengths)
        available = max(0, C.CARVE_MAX_FILES - len(self.results))
        if occurrences > available:
            self.truncated = True
        for index in range(min(occurrences, available)):
            separator = raw_line.find(",", start, end)
            stop = end if separator < 0 else separator
            if stop > start:
                details = (
                    ts,
                    stream,
                    types[index].strip() if types_aligned else "",
                    lengths[index] if lengths_aligned else "",
                )
                self._write_body(raw_line, start, stop, details, endpoints)
            start = stop + 1

    def _write_body(self, raw_line: str, start: int, end: int, metadata: tuple[str, ...], endpoints: list[str]) -> None:
        """Write one body from offsets in the original parser line."""
        import hashlib

        separators = raw_line.count(":", start, end) + raw_line.count(" ", start, end)
        digits = end - start - separators
        if digits > 2 * C.CARVE_MAX_FILE_BYTES or separators > C.CARVE_MAX_FILE_BYTES:
            self.truncated = True
            return
        ts, stream_id, ctype, clen = metadata
        src_v4, dst_v4, src_v6, dst_v6 = endpoints
        # Tunnelled frames list several addresses comma-joined; the first is the outer header.
        src_ip = (src_v4 or src_v6).split(",")[0].strip()
        dst_ip = (dst_v4 or dst_v6).split(",")[0].strip()
        hex_body = _body_is_hex(raw_line, start, end, digits)
        candidate: Path | None = None
        decoded_size = 0
        digest = hashlib.sha256()
        try:
            descriptor, candidate_name = tempfile.mkstemp(prefix=".carve-", suffix=".tmp", dir=self.out_dir)
            candidate = Path(candidate_name)
            with os.fdopen(descriptor, "wb") as output:
                output.write(WRAPPED_CARVE_HEADER)
                with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as wrapped:
                    for chunk in _carve_body_chunks(raw_line, start, end, hex_body=hex_body):
                        decoded_size += len(chunk)
                        if decoded_size > C.CARVE_MAX_FILE_BYTES:
                            raise _CarveSizeExceeded
                        digest.update(chunk)
                        wrapped.write(chunk)
                os.fchmod(output.fileno(), 0o400)
            file_hash = digest.hexdigest()
            fpath = self.stored.get(file_hash)
            if fpath is None:
                if self.stored_bytes + decoded_size > C.CARVE_MAX_TOTAL_BYTES:
                    self.truncated = True
                    return
                fpath = Path(self.out_dir) / f"{file_hash}.carved.gz"
                os.link(candidate, fpath)
                self.stored[file_hash] = fpath
                self.stored_bytes += decoded_size
        except _CarveSizeExceeded:
            self.truncated = True
            return
        except OSError as exc:
            logger.warning("Failed to write carved file %s: %s", candidate, exc)
            return
        finally:
            if candidate is not None:
                candidate.unlink(missing_ok=True)
        self.results.append(
            {
                "time": ts,
                "tcp_stream": stream_id,
                "content_type": ctype,
                "content_length": clen,
                "sha256": file_hash,
                "path": str(fpath),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
            }
        )
        self.processed += 1
        if self.phase:
            # Total line count is unknown while streaming: capped monotone progression.
            self.phase.set(min(90, 10 + self.processed), f"Carved {self.processed}")


def carve_http_payloads(
    pcap_path: str,
    out_dir: str,
    phase=None,
    warnings: list[str] | None = None,
    deadline: JobDeadline | None = None,
) -> CarveResults:
    import logging
    import pathlib
    import subprocess
    import threading

    from app.security.parser_exec import parser_command
    from app.utils.common import find_bin

    logger = logging.getLogger(__name__)

    from app.pipeline.tshark_fused import current_fused_session

    session = current_fused_session()
    if session is not None:
        session.run_once()
        return session.finish_carve(phase)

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
    acc = CarveAccumulator(out_dir, phase)
    skipped_early = False

    def _consume_line(raw_line: str) -> None:
        acc.consume_line(raw_line)

    def _consume_timeout_output(exc: subprocess.TimeoutExpired) -> None:
        if acc.lines_read > 0 or not exc.output:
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
                if len(acc.results) >= C.CARVE_MAX_FILES:
                    acc.truncated = True
                    skipped_early = True
                    break
                if raw_line is None:
                    acc.lines_read += 1
                    acc.truncated = True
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
                    logger.debug("Could not reap the stopped HTTP carving process")

    deadline_hit = deadline is not None and (deadline.expired() or (timed_out.is_set() and deadline_limited))
    if deadline_hit and warnings is not None and WARNING_JOB_DEADLINE not in warnings:
        warnings.append(WARNING_JOB_DEADLINE)
    if acc.truncated and warnings is not None and WARNING_CARVE_TRUNCATED not in warnings:
        warnings.append(WARNING_CARVE_TRUNCATED)

    if timed_out.is_set():
        logger.warning(
            "tshark carve timed out after %ss; keeping %d carved payload(s)",
            timeout_s,
            len(acc.results),
        )
        if phase:
            phase.done(
                f"HTTP carving stopped: job deadline reached (kept {len(acc.results)} bodies)."
                if deadline_hit
                else f"tshark carve timed out (kept {len(acc.results)} bodies)."
            )
        return CarveResults(acc.results, timed_out=True, deadline_hit=deadline_hit)

    if proc is not None and not skipped_early and proc.returncode not in (0, None) and not acc.results:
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
            phase.done(f"Carved {len(acc.results)} bodies{' (limit reached)' if acc.truncated else ''}.")
    scan_complete = proc is not None and not skipped_early and proc.returncode == 0
    return CarveResults(acc.results, deadline_hit=deadline_hit, scan_complete=scan_complete)
