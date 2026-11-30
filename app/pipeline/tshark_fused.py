"""One tshark read shared by the TLS certificate and HTTP carve stages.

The standalone commands stay available. When both stages need the capture, the
runner activates a :class:`FusedSession` and each stage consumes that session
instead of starting its own tshark. Zeek-first TLS never activates the session:
the certificate stage then reads ``ssl.log`` and ``x509.log`` only.
"""

from __future__ import annotations

import contextvars
import logging
import subprocess
import threading
import time
from pathlib import Path

from app import config as C
from app.pipeline.carve import (
    _MAX_CARVE_METADATA_CHARS,
    WARNING_CARVE_TRUNCATED,
    CarveAccumulator,
    CarveError,
    CarveResults,
    _bounded_tshark_lines,
)
from app.pipeline.progress import WARNING_JOB_DEADLINE, JobDeadline
from app.pipeline.tls_certs import (
    TSHARK_CERT_FIELDS,
    CertificateResults,
    _first_occurrence,
    _split_tshark_fields,
    certificate_from_tshark_line,
)

logger = logging.getLogger(__name__)

# Carve columns that are not already in the certificate field list. Certificate
# fields stay a prefix so ``_parse_tshark_cert_line`` keeps its indexes.
FUSED_EXTRA_FIELDS = ("tcp.stream", "http.content_type", "http.content_length", "http.file_data")
FUSED_FIELDS = TSHARK_CERT_FIELDS + FUSED_EXTRA_FIELDS
_FUSED: contextvars.ContextVar[FusedSession | None] = contextvars.ContextVar("pcap_hunter_fused_tshark", default=None)
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def current_fused_session() -> FusedSession | None:
    """Return the fused read active on this context, if the runner started one."""
    return _FUSED.get()


def activate_fused_session(session: FusedSession) -> contextvars.Token:
    """Publish ``session`` for the current context. Reset the returned token."""
    return _FUSED.set(session)


def reset_fused_session(token: contextvars.Token) -> None:
    """Drop a session published with :func:`activate_fused_session`."""
    _FUSED.reset(token)


def fused_tshark_command(tshark: str, pcap_path: str) -> list[str]:
    """Argv for the single certificate + carve read, before the parser launcher.

    Args:
        tshark: Resolved tshark binary.
        pcap_path: Capture to read once.

    Returns:
        The same ``-n`` / field mode the TLS stage uses, with carve columns appended
        and a display filter that is the union of the two standalone filters.
    """
    command = [
        tshark,
        "-n",
        "-r",
        str(pcap_path),
        "-Y",
        "tls.handshake.certificate || (http && http.file_data)",
        "-T",
        "fields",
        "-E",
        "separator=|",
        "-E",
        "quote=d",
        "-E",
        "occurrence=a",
    ]
    for field in FUSED_FIELDS:
        command.extend(["-e", field])
    return command


def _first_file_data(value: str) -> str:
    """First ``http.file_data`` occurrence when tshark comma-joins hex blobs.

    ``-E occurrence=a`` is required for certificate chains. A byte field joined
    the same way is comma-separated hex. Text that itself contains commas is
    left intact so the carve decoder's non-hex fallback still sees it.
    """
    if "," not in value:
        return value
    pieces = [piece.strip() for piece in value.split(",") if piece.strip()]

    def _hex_piece(piece: str) -> bool:
        compact = piece.replace(":", "").replace(" ", "")
        return bool(compact) and len(compact) % 2 == 0 and all(char in _HEX_DIGITS for char in compact)

    if pieces and all(_hex_piece(piece) for piece in pieces):
        return pieces[0]
    return value


def carve_tab_line(line: str) -> str | None:
    """Rebuild one standalone carve line from a fused tshark line.

    Args:
        line: One fused ``-T fields`` line, without requiring a trailing newline.

    Returns:
        A tab-separated carve line, or None when the packet has no HTTP body.
    """
    parts = _split_tshark_fields(line.rstrip("\r\n"), "|")
    fields = {name: parts[index] if index < len(parts) else "" for index, name in enumerate(FUSED_FIELDS)}
    body = _first_file_data(fields.get("http.file_data", ""))
    if not body:
        return None
    columns = [
        _first_occurrence(fields.get("frame.time_epoch", "")),
        _first_occurrence(fields.get("tcp.stream", "")),
        _first_occurrence(fields.get("http.content_type", "")),
        _first_occurrence(fields.get("http.content_length", "")),
        body,
        _first_occurrence(fields.get("ip.src", "")),
        _first_occurrence(fields.get("ip.dst", "")),
        _first_occurrence(fields.get("ipv6.src", "")),
        _first_occurrence(fields.get("ipv6.dst", "")),
    ]
    return "\t".join(columns)


class FusedSession:
    """One tshark process whose stdout feeds both stage parsers."""

    def __init__(
        self,
        pcap_path: str,
        out_dir: str,
        *,
        deadline: JobDeadline | None = None,
        tls_phase=None,
        carve_phase=None,
    ) -> None:
        self.pcap_path = pcap_path
        self.out_dir = out_dir
        self.deadline = deadline
        self.tls_phase = tls_phase
        self.carve_phase = carve_phase
        self.warnings: list[str] = []
        self.certificates = CertificateResults()
        self.carved = CarveResults()
        self.carve_error: CarveError | None = None
        self.command: list[str] = []
        self._missing_tshark = False
        self._lock = threading.Lock()
        self._done = threading.Event()
        self._started = False

    def run_once(self) -> None:
        """Run the shared tshark, or wait for the caller that already started it."""
        with self._lock:
            owner = not self._started
            self._started = True
        if not owner:
            self._done.wait()
            return
        try:
            self._execute()
        finally:
            self._done.set()

    def finish_carve(self, phase) -> CarveResults:
        """Return the carve manifest, raising :class:`CarveError` on a hard failure.

        Args:
            phase: Carve progress handle. The first completion message wins.
        """
        if self.carve_error is not None:
            if phase:
                phase.done("Tshark missing." if self._missing_tshark else "tshark failed.")
            raise self.carve_error
        carved = self.carved
        if phase:
            if carved.timed_out:
                phase.done(
                    f"HTTP carving stopped: job deadline reached (kept {len(carved)} bodies)."
                    if carved.deadline_hit
                    else f"tshark carve timed out (kept {len(carved)} bodies)."
                )
            elif carved.deadline_hit:
                phase.done("HTTP carving stopped: job deadline reached.")
            elif phase.should_skip():
                phase.done("HTTP carving skipped.")
            else:
                limited = WARNING_CARVE_TRUNCATED in self.warnings
                phase.done(f"Carved {len(carved)} bodies{' (limit reached)' if limited else ''}.")
        return carved

    def _ingest(
        self, raw_line: str, acc: CarveAccumulator, certs: list, *, accept_cert: bool, accept_carve: bool
    ) -> None:
        if accept_cert:
            if self.tls_phase and len(certs) % 10 == 0:
                self.tls_phase.set(min(70, 10 + len(certs) // 10), f"Processing certificate {len(certs) + 1}...")
            try:
                cert = certificate_from_tshark_line(raw_line)
            except Exception as exc:
                logger.debug("Failed to parse certificate line: %s", exc)
            else:
                if cert is not None:
                    certs.append(cert)
        if not accept_carve or len(acc.results) >= C.CARVE_MAX_FILES:
            if accept_carve and len(acc.results) >= C.CARVE_MAX_FILES:
                acc.truncated = True
            return
        tab = carve_tab_line(raw_line)
        if tab is not None:
            acc.consume_line(tab + "\n")

    def _consume_timeout_output(self, exc: subprocess.TimeoutExpired, acc: CarveAccumulator, certs: list) -> None:
        if acc.lines_read or certs or not exc.output:
            return
        partial = exc.output.decode("utf-8", errors="surrogateescape") if isinstance(exc.output, bytes) else exc.output
        for raw_line in partial.splitlines(keepends=True):
            if not raw_line.endswith(("\n", "\r")):
                logger.debug("Discarding unterminated final fused fragment from timed-out output")
                continue
            self._ingest(raw_line, acc, certs, accept_cert=True, accept_carve=True)

    def _execute(self) -> None:
        from app.security.parser_exec import parser_command
        from app.utils.common import find_bin

        Path(self.out_dir).mkdir(parents=True, exist_ok=True)
        tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
        if not tshark:
            logger.warning("Tshark binary not found for carving.")
            self._missing_tshark = True
            self.carve_error = CarveError("Tshark binary not found for carving.")
            self.certificates = CertificateResults()
            return

        self.command = fused_tshark_command(tshark, self.pcap_path)
        if self.tls_phase:
            self.tls_phase.set(10, "Extracting TLS certificates...")
        if self.carve_phase:
            self.carve_phase.set(5, "Running tshark…")

        started = time.monotonic()
        tls_limit = float(C.TLS_EXTRACT_TIMEOUT_SECONDS)
        if self.deadline is not None:
            carve_limit = min(float(C.CARVE_TIMEOUT_SECONDS), self.deadline.remaining_seconds())
        else:
            carve_limit = float(C.CARVE_TIMEOUT_SECONDS)
        deadline_limited = self.deadline is not None and carve_limit < float(C.CARVE_TIMEOUT_SECONDS)
        overall = max(tls_limit, carve_limit, 0.0)
        acc = CarveAccumulator(self.out_dir, self.carve_phase)
        certs: list = []
        tls_timed_out = False
        carve_timed_out = False
        skipped_early = False
        timed_out = threading.Event()
        stderr_lines: list[str] = []

        try:
            argv, env = parser_command(self.command)
            proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except subprocess.TimeoutExpired as exc:
            timed_out.set()
            tls_timed_out = True
            carve_timed_out = True
            self._consume_timeout_output(exc, acc, certs)
            proc = None
        except Exception as exc:
            logger.error("Failed to run tshark: %s", exc)
            self.carve_error = CarveError(f"tshark exec failed: {exc}")
            self.certificates = CertificateResults()
            return

        stderr_thread: threading.Thread | None = None
        if proc is not None:

            def _kill() -> None:
                timed_out.set()
                proc.kill()

            watchdog = threading.Timer(overall, _kill)
            watchdog.daemon = True
            watchdog.start()

            def _drain_stderr() -> None:
                try:
                    for err_line in proc.stderr:
                        stderr_lines.append(err_line)
                except (OSError, ValueError):  # pragma: no cover - pipe closed during kill
                    pass

            if proc.stderr is not None:
                stderr_thread = threading.Thread(target=_drain_stderr, name="fused-stderr-drain", daemon=True)
                stderr_thread.start()

            unterminated: str | None = None
            max_line_chars = 3 * C.CARVE_MAX_FILE_BYTES + 8 * _MAX_CARVE_METADATA_CHARS + 10
            try:
                for raw_line in _bounded_tshark_lines(proc.stdout, max_line_chars):
                    elapsed = time.monotonic() - started
                    accept_cert = elapsed < tls_limit
                    accept_carve = elapsed < carve_limit and len(acc.results) < C.CARVE_MAX_FILES
                    if self.carve_phase and self.carve_phase.should_skip():
                        accept_carve = False
                    if not accept_cert:
                        tls_timed_out = True
                    if not accept_carve and elapsed >= carve_limit:
                        carve_timed_out = True
                    if not accept_cert and not accept_carve:
                        skipped_early = True
                        timed_out.set()
                        break
                    if raw_line is None:
                        acc.lines_read += 1
                        acc.truncated = True
                        continue
                    if not raw_line.endswith(("\n", "\r")):
                        unterminated = (unterminated or "") + raw_line
                        continue
                    if unterminated is not None:
                        raw_line = unterminated + raw_line
                        unterminated = None
                    self._ingest(raw_line, acc, certs, accept_cert=accept_cert, accept_carve=accept_carve)
                if not skipped_early:
                    proc.wait()
                if (
                    unterminated is not None
                    and not timed_out.is_set()
                    and not skipped_early
                    and proc.returncode
                    in (
                        0,
                        None,
                    )
                ):
                    self._ingest(unterminated, acc, certs, accept_cert=True, accept_carve=True)
                elif unterminated is not None:
                    logger.debug("Discarding unterminated final fused fragment after interrupted tshark exit")
            except subprocess.TimeoutExpired as exc:
                timed_out.set()
                tls_timed_out = True
                carve_timed_out = True
                self._consume_timeout_output(exc, acc, certs)
            finally:
                watchdog.cancel()
                if proc.poll() is None:
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except Exception:  # pragma: no cover - unkillable child / mocked wait
                        pass
            if stderr_thread is not None:
                stderr_thread.join(timeout=5)

        if timed_out.is_set():
            # The shared process can be killed for the longer budget after the other
            # stage already stopped for a cap or a skip. Only a stage still waiting
            # on the read is a timeout.
            elapsed = time.monotonic() - started
            if elapsed >= tls_limit:
                tls_timed_out = True
            carve_still_open = len(acc.results) < C.CARVE_MAX_FILES and not (
                self.carve_phase is not None and self.carve_phase.should_skip()
            )
            if elapsed >= carve_limit and carve_still_open:
                carve_timed_out = True

        deadline_hit = self.deadline is not None and (self.deadline.expired() or (carve_timed_out and deadline_limited))
        if deadline_hit and WARNING_JOB_DEADLINE not in self.warnings:
            self.warnings.append(WARNING_JOB_DEADLINE)
        if acc.truncated and WARNING_CARVE_TRUNCATED not in self.warnings:
            self.warnings.append(WARNING_CARVE_TRUNCATED)

        if proc is not None and not carve_timed_out and not skipped_early and proc.returncode not in (0, None):
            if not acc.results:
                if proc.returncode == 127:
                    self.carve_error = CarveError("tshark exec failed: parser launcher could not start tshark (rc=127)")
                else:
                    self.carve_error = CarveError(f"tshark exited with code {proc.returncode} without carved payloads")
            if not certs and not tls_timed_out:
                logger.warning("tshark returned %s: %s", proc.returncode, "".join(stderr_lines).strip())

        self.certificates = CertificateResults(certs, timed_out=tls_timed_out)
        self.carved = CarveResults(acc.results, timed_out=carve_timed_out, deadline_hit=deadline_hit)
        if tls_timed_out:
            logger.warning(
                "tshark timed out during certificate extraction after %ss; keeping %d parsed certificate(s)",
                tls_limit,
                len(certs),
            )
        if carve_timed_out:
            logger.warning(
                "tshark carve timed out after %ss; keeping %d carved payload(s)",
                carve_limit,
                len(acc.results),
            )
        if self.tls_phase and not tls_timed_out:
            self.tls_phase.set(80, f"Found {len(certs)} certificates")
