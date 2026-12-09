"""One tshark read shared by the TLS certificate and HTTP carve stages.

The standalone commands stay available. When both stages need the capture, the
runner activates a :class:`FusedSession` and each stage consumes that session
instead of starting its own tshark. Zeek-first TLS never activates the session:
the certificate stage then reads ``ssl.log`` and ``x509.log`` only.
"""

from __future__ import annotations

import contextvars
import logging
import os
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import IO, cast

from app import config as C
from app.pipeline.carve import (
    _MAX_CARVE_METADATA_CHARS,
    WARNING_CARVE_TRUNCATED,
    CarveAccumulator,
    CarveError,
    CarveResults,
    _bounded_tshark_lines,
    carve_http_payloads,
)
from app.pipeline.progress import WARNING_JOB_DEADLINE, DeadlinePhaseHandle, JobDeadline
from app.pipeline.tls_certs import (
    TSHARK_CERT_FIELDS,
    Certificate,
    CertificateResults,
    certificate_from_tshark_line,
    extract_certificates_tshark,
)

logger = logging.getLogger(__name__)

# Carve columns that are not already in the certificate field list. Certificate
# fields stay a prefix so ``_parse_tshark_cert_line`` keeps its indexes.
FUSED_EXTRA_FIELDS = ("tcp.stream", "http.content_type", "http.content_length", "http.file_data")
FUSED_FIELDS = TSHARK_CERT_FIELDS + FUSED_EXTRA_FIELDS
_CARVE_FIELDS = (
    "frame.time_epoch",
    "tcp.stream",
    "http.content_type",
    "http.content_length",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
)
_CARVE_COLUMNS = tuple(FUSED_FIELDS.index(name) for name in _CARVE_FIELDS)
_FUSED: contextvars.ContextVar[FusedSession | None] = contextvars.ContextVar("pcap_hunter_fused_tshark", default=None)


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


def _field_bounds(line: str) -> list[tuple[int, int]]:
    """Locate the quoted TShark fields without copying their contents."""
    line_end = len(line)
    while line_end and line[line_end - 1] in "\r\n":
        line_end -= 1
    bounds = []
    start = 0
    for _ in FUSED_FIELDS:
        if line.startswith('"', start):
            end = line.find('"', start + 1, line_end)
            while end >= 0 and line.startswith('"', end + 1):
                end = line.find('"', end + 2, line_end)
            if end < 0 or (end + 1 < line_end and line[end + 1] != "|"):
                return []
            end += 1
        else:
            end = line.find("|", start, line_end)
            if end < 0:
                end = line_end
        if start > end:
            return []
        bounds.append((start, end))
        start = end + 1
    return bounds


def _has_http_body(line: str) -> bool:
    return not line.endswith(("|", "|\n", "|\r", "|\r\n"))


def _consume_carve(line: str, fields: list[tuple[int, int]], acc: CarveAccumulator) -> None:
    acc.lines_read += 1
    metadata = []
    for index in _CARVE_COLUMNS:
        start, end = fields[index]
        quoted = line.startswith('"', start)
        if end - start > 2 * _MAX_CARVE_METADATA_CHARS + 2:
            acc.truncated = True
            return
        value = line[start + 1 : end - 1].replace('""', '"') if quoted else line[start:end]
        if len(value) > _MAX_CARVE_METADATA_CHARS:
            acc.truncated = True
            return
        metadata.append(value)
    start, end = fields[-1]
    # The byte-array column contains hex and occurrence separators. Strip its
    # outer quotes by offset and leave decoding to the bounded body writer.
    if line.startswith('"', start):
        start += 1
        end -= 1
    if start < end:
        acc.consume_body(line, start, end, tuple(metadata[:4]), metadata[4:])


def _has_certificate(line: str) -> bool:
    # The first four fields are a frame number, IP addresses and a port.
    start = 0
    for _ in range(4):
        end = line.find("|", start)
        if end < 0:
            return False
        start = end + 1
    return line.startswith('"', start)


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
        self._tls_parse_failures = 0
        self.out_dir = out_dir
        self.deadline = deadline
        self.tls_phase = tls_phase
        self.carve_phase = carve_phase
        self.warnings: list[str] = []
        self.certificates: list[Certificate] = CertificateResults()
        self.carved = CarveResults()
        self.carve_error: CarveError | None = None
        self.tls_skipped = False
        self._carve_finished = False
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
        if phase and not self._carve_finished:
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
        accept_cert = accept_cert and _has_certificate(raw_line)
        accept_carve = accept_carve and self.carve_error is None and _has_http_body(raw_line)
        if not (accept_cert or accept_carve):
            return
        fields = _field_bounds(raw_line)
        if not fields:
            return
        if accept_cert:
            if self.tls_phase and len(certs) % 10 == 0:
                self.tls_phase.set(min(70, 10 + len(certs) // 10), f"Processing certificate {len(certs) + 1}...")
            try:
                cert = certificate_from_tshark_line(raw_line[: fields[len(TSHARK_CERT_FIELDS) - 1][1]])
            except Exception as exc:
                self._tls_parse_failures += 1
                logger.debug("Failed to parse certificate line: %s", exc)
            else:
                if cert is not None:
                    certs.append(cert)
        if accept_carve:
            try:
                _consume_carve(raw_line, fields, acc)
            except Exception as exc:
                # The standalone runner marks this as a carve failure. The
                # shared reader still owns the TLS rows that follow this body.
                self.carve_error = CarveError(f"Could not process carved HTTP body: {exc}")

    def _consume_timeout_output(self, exc: subprocess.TimeoutExpired, acc: CarveAccumulator, certs: list) -> None:
        if acc.lines_read or certs or not exc.output:
            return
        partial = exc.output.decode("utf-8", errors="surrogateescape") if isinstance(exc.output, bytes) else exc.output
        for raw_line in partial.splitlines(keepends=True):
            if not raw_line.endswith(("\n", "\r")):
                logger.debug("Discarding unterminated final fused fragment from timed-out output")
                continue
            self._ingest(raw_line, acc, certs, accept_cert=True, accept_carve=True)

    def _run_remaining_consumer(self) -> bool:
        """Handle skips and deadlines before launch. Return whether fusion is unnecessary."""
        self.tls_skipped = bool(self.tls_phase and self.tls_phase.should_skip())
        deadline_expired = self.deadline is not None and self.deadline.expired()
        carve_skipped = deadline_expired or bool(self.carve_phase and self.carve_phase.should_skip())
        if deadline_expired:
            self.carved = CarveResults(deadline_hit=True)
            self.warnings.append(WARNING_JOB_DEADLINE)
        if self.tls_skipped and not carve_skipped:
            phase = self.carve_phase
            if phase and self.deadline is not None:
                phase = DeadlinePhaseHandle(phase, self.deadline)
            token = _FUSED.set(None)
            try:
                self.carved = carve_http_payloads(
                    self.pcap_path, self.out_dir, phase=phase, warnings=self.warnings, deadline=self.deadline
                )
                self._carve_finished = True
            except (CarveError, OSError) as exc:
                self.carve_error = CarveError(str(exc))
            finally:
                _FUSED.reset(token)
        elif carve_skipped and not self.tls_skipped:
            self.certificates = extract_certificates_tshark(self.pcap_path, self.tls_phase)
        return self.tls_skipped or carve_skipped

    def _execute(self) -> None:
        from app.security.parser_exec import parser_command
        from app.utils.common import find_bin

        if self._run_remaining_consumer():
            return
        try:
            Path(self.out_dir).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self.carve_error = CarveError(f"Could not create the carve output directory: {exc}")
            self.tls_skipped = bool(self.tls_phase and self.tls_phase.should_skip())
            if not self.tls_skipped:
                self.certificates = extract_certificates_tshark(self.pcap_path, self.tls_phase)
            return
        tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
        if not tshark:
            logger.warning("Tshark binary not found for carving.")
            self._missing_tshark = True
            self.carve_error = CarveError("Tshark binary not found for carving.")
            self.certificates = CertificateResults()
            return

        command = fused_tshark_command(tshark, self.pcap_path)
        if self.tls_phase:
            self.tls_phase.set(10, "Extracting TLS certificates...")
        if self.carve_phase:
            self.carve_phase.set(5, "Running tshark…")

        tls_limit = float(C.TLS_EXTRACT_TIMEOUT_SECONDS)
        carve_limit = float(C.CARVE_TIMEOUT_SECONDS)
        acc = CarveAccumulator(self.out_dir, self.carve_phase)
        certs: list = []
        tls_timed_out = False
        carve_timed_out = False
        carve_capped = False
        carve_skipped = False
        carve_waiting_at_watchdog = False
        skipped_early = False
        timed_out = threading.Event()
        stderr_lines: list[str] = []
        use_process_group = os.name == "posix"

        try:
            argv, env = parser_command(command)
            # A Skip can arrive while the output directory or launcher is
            # being prepared. Decide again at the parser launch boundary.
            if self._run_remaining_consumer():
                return
            self.command = command
            proc = subprocess.Popen(
                argv,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=use_process_group,
            )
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
            started = time.monotonic()
            if self.deadline is not None:
                carve_limit = min(carve_limit, self.deadline.remaining_seconds())
            overall = max(tls_limit, carve_limit, 0.0)
            group_id = getattr(proc, "pid", None) if use_process_group else None

            def _terminate() -> None:
                try:
                    if group_id is None:
                        proc.kill()
                        return
                    # Reap a naturally exited leader before signalling its
                    # group. The group can outlive the leader and hold pipes.
                    proc.poll()
                    try:
                        os.killpg(group_id, signal.SIGKILL)
                    except PermissionError:
                        # macOS can report EPERM if the leader exited between
                        # poll and killpg. Reap it and retry for descendants.
                        if proc.poll() is None:
                            proc.kill()
                        else:
                            os.killpg(group_id, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError as exc:
                    logger.warning("Could not terminate the tshark parser: %s", exc)

            def _kill() -> None:
                nonlocal carve_waiting_at_watchdog
                carve_waiting_at_watchdog = not (carve_capped or carve_skipped or self.carve_error is not None)
                timed_out.set()
                _terminate()

            watchdog = threading.Timer(overall, _kill)
            watchdog.daemon = True
            watchdog.start()

            def _drain_stderr() -> None:
                try:
                    for err_line in cast("IO[str]", proc.stderr):
                        stderr_lines.append(err_line)
                except (OSError, ValueError):  # pragma: no cover - pipe closed during kill
                    pass

            if proc.stderr is not None:
                stderr_thread = threading.Thread(target=_drain_stderr, name="fused-stderr-drain", daemon=True)
                stderr_thread.start()

            unterminated: tuple[str, bool, bool] | None = None
            max_line_chars = 3 * C.CARVE_MAX_FILE_BYTES + 16 * _MAX_CARVE_METADATA_CHARS + 3 * len(FUSED_FIELDS)
            try:
                for raw_line in _bounded_tshark_lines(proc.stdout, max_line_chars):
                    elapsed = time.monotonic() - started
                    # A shorter consumer stops accepting rows while its peer keeps
                    # reading. The final watchdog stops the producer, so consumers
                    # still open at that point can drain complete buffered rows.
                    if tls_limit < overall and elapsed >= tls_limit:
                        tls_timed_out = True
                    carve_deadline = self.deadline is not None and self.deadline.expired()
                    if not (carve_capped or carve_skipped) and (
                        carve_deadline or (carve_limit < overall and elapsed >= carve_limit)
                    ):
                        carve_timed_out = True
                    if not carve_timed_out and self.carve_phase and self.carve_phase.should_skip():
                        carve_skipped = True
                    accept_cert = not tls_timed_out
                    accept_carve = not (
                        carve_capped or carve_skipped or carve_timed_out or self.carve_error is not None
                    )
                    if not accept_cert and not accept_carve:
                        skipped_early = True
                        break
                    if raw_line is None:
                        if accept_carve:
                            acc.lines_read += 1
                            acc.truncated = True
                        continue
                    if accept_carve and len(acc.results) >= C.CARVE_MAX_FILES:
                        carve_capped = _has_http_body(raw_line)
                        if carve_capped:
                            acc.truncated = True
                            accept_carve = False
                    if not raw_line.endswith(("\n", "\r")):
                        unterminated = (raw_line, accept_cert, accept_carve)
                        continue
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
                    fragment, accept_cert, accept_carve = unterminated
                    self._ingest(fragment, acc, certs, accept_cert=accept_cert, accept_carve=accept_carve)
                elif unterminated is not None:
                    logger.debug("Discarding unterminated final fused fragment after interrupted tshark exit")
            except subprocess.TimeoutExpired as exc:
                timed_out.set()
                tls_timed_out = True
                carve_timed_out = True
                self._consume_timeout_output(exc, acc, certs)
            finally:
                watchdog.cancel()
                pipes_open = skipped_early or (stderr_thread is not None and stderr_thread.is_alive())
                if proc.poll() is None or (group_id is not None and pipes_open):
                    _terminate()
                if proc.returncode is None:
                    try:
                        proc.wait(timeout=5)
                    except Exception:  # pragma: no cover - unkillable child / mocked wait
                        logger.debug("Could not reap the stopped fused parser process")
            if stderr_thread is not None:
                stderr_thread.join(timeout=5)

        if timed_out.is_set():
            tls_timed_out = True
            carve_timed_out |= carve_waiting_at_watchdog

        deadline_hit = self.deadline is not None and self.deadline.expired()
        if deadline_hit and WARNING_JOB_DEADLINE not in self.warnings:
            self.warnings.append(WARNING_JOB_DEADLINE)
        if acc.truncated and WARNING_CARVE_TRUNCATED not in self.warnings:
            self.warnings.append(WARNING_CARVE_TRUNCATED)

        if proc is not None and proc.returncode not in (0, None):
            if self.carve_error is None and not (
                carve_timed_out or carve_capped or carve_skipped or skipped_early or acc.results
            ):
                if proc.returncode == 127:
                    self.carve_error = CarveError("tshark exec failed: parser launcher could not start tshark (rc=127)")
                else:
                    self.carve_error = CarveError(f"tshark exited with code {proc.returncode} without carved payloads")
            if not certs and not tls_timed_out:
                logger.warning("tshark returned %s: %s", proc.returncode, "".join(stderr_lines).strip())

        scan_complete = proc is not None and not skipped_early and proc.returncode == 0
        self.certificates = CertificateResults(
            certs,
            timed_out=tls_timed_out,
            scan_complete=scan_complete and not tls_timed_out,
            parse_failures=self._tls_parse_failures,
        )
        # The peer can finish the read after carving stops consuming rows.
        carve_complete = scan_complete and not (
            carve_timed_out or carve_capped or carve_skipped or self.carve_error is not None
        )
        self.carved = CarveResults(
            acc.results, timed_out=carve_timed_out, deadline_hit=deadline_hit, scan_complete=carve_complete
        )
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
