"""SSL/TLS Certificate extraction and analysis.

Extracts X.509 certificates from PCAP files and analyzes them for:
- Certificate validity
- Self-signed detection
- Expired/not-yet-valid certificates
- Suspicious certificate patterns
"""

from __future__ import annotations

import hashlib
import logging
import re
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, cast

import pandas as pd

from app import config as C
from app.contracts.tls import MAX_CERTIFICATE_ALERTS, _certificate_alerts_for
from app.contracts.tls import certificate_alerts_from_analysis as certificate_alerts_from_analysis
from app.pipeline.state import PhaseHandle
from app.security.parser_exec import parser_command
from app.utils.common import find_bin

# Optional: Use cryptography library for robust certificate parsing
try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

logger = logging.getLogger(__name__)

# --- Constants ---
MAX_SANS_DISPLAY = 10
MAX_ZEEK_SSL_ENTRIES = 100
MAX_CERTIFICATES_DISPLAY = 100
WEAK_RSA_KEY_BITS = 2048
WEAK_EC_KEY_BITS = 256
HIGH_RISK_SCORE_THRESHOLD = 0.5
LONG_VALIDITY_DAYS = 3650  # 10 years
EXPIRY_WARNING_DAYS = 30
MAX_SERVER_IPS_PER_CERT = 20
# Observations kept per fingerprint while certificates are grouped. Alerts use
# these rows, not the first server's frame. The cap is stored on the certificate.
MAX_CERT_OBSERVATIONS = 20
WELL_KNOWN_PORT_MAX = 1023

# tshark fields, in output order. New fields are appended so the leading six keep
# the positions older saved command lines / fixtures used.
TSHARK_CERT_FIELDS = (
    "frame.number",
    "ip.src",
    "ip.dst",
    "tcp.dstport",
    "tls.handshake.certificate",
    "tls.handshake.extensions_server_name",
    "x509sat.uTF8String",
    "x509sat.printableString",
    "x509ce.dNSName",
    "x509af.utcTime",
    "x509af.generalizedTime",
    "x509af.serialNumber",
    "x509af.algorithm.id",
    "frame.time_epoch",
    "tcp.srcport",
    "ipv6.src",
    "ipv6.dst",
)
_FIELD_INDEX = {name: idx for idx, name in enumerate(TSHARK_CERT_FIELDS)}


class CertificateResults(list):
    """Certificates with TShark scan coverage."""

    def __init__(self, iterable=(), *, timed_out: bool = False, scan_complete: bool = False) -> None:
        super().__init__(iterable)
        self.timed_out = timed_out
        self.scan_complete = scan_complete


@dataclass
class Certificate:
    """Parsed X.509 certificate data."""

    # Core fields
    serial: str
    subject_cn: str
    subject_o: str
    issuer_cn: str
    issuer_o: str
    not_before: datetime | None
    not_after: datetime | None
    fingerprint_sha256: str
    fingerprint_sha1: str

    # Extended fields
    sans: list[str] = field(default_factory=list)
    key_type: str = ""
    key_bits: int = 0
    signature_algorithm: str = ""
    version: int = 3

    # Analysis results
    is_self_signed: bool = False
    is_expired: bool = False
    is_not_yet_valid: bool = False
    days_until_expiry: int | None = None
    risk_score: float = 0.0
    risk_reasons: list[str] = field(default_factory=list)

    # Connection info. ``dst_ip``/``dst_port`` are the TLS *server* endpoint and
    # ``src_ip`` the client, whichever direction the Certificate frame travelled.
    server_name: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0

    # Capture context
    observed_at: datetime | None = None  # frame time of the Certificate message
    validity_reference: str = ""  # "capture", "explicit" or "now" - what expiry was judged against
    cert_role: str = "server"  # "client" for a client certificate (mutual TLS)
    chain_length: int = 1
    frame_number: int | None = None
    src_port: int = 0
    source: str = "tshark"
    zeek_uid: str | None = None


def parse_datetime(dt_str: str) -> datetime | None:
    """Parse various datetime formats from certificate fields."""
    if not dt_str or dt_str == "-":
        return None

    # Common formats from tshark
    formats = [
        "%b %d %H:%M:%S %Y GMT",
        "%Y-%m-%d %H:%M:%S",
        "%Y%m%d%H%M%SZ",
        "%b %d %H:%M:%S %Y",
    ]

    dt_str = dt_str.strip()
    for fmt in formats:
        try:
            return datetime.strptime(dt_str, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue

    logger.debug("Failed to parse datetime: %s", dt_str)
    return None


def _split_tshark_fields(line: str, separator: str = "|") -> list[str]:
    """Split one ``tshark -T fields -E quote=d`` output line into raw field values.

    tshark wraps every non-empty field in double quotes (empty fields stay bare),
    backslash-escapes embedded quotes, and a quoted field may legally contain the
    separator (an organisation name with ``|`` in it). Unquoted lines, as produced
    without ``-E quote``, split the same way.

    Args:
        line: One output line, without the trailing newline.
        separator: Field separator passed to ``-E separator=``.

    Returns:
        Field values with the surrounding quotes and escapes removed.
    """
    fields: list[str] = []
    buf: list[str] = []
    in_quotes = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_quotes:
            if ch == "\\" and i + 1 < n:
                nxt = line[i + 1]
                buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                i += 2
                continue
            if ch == '"':
                if i + 1 < n and line[i + 1] == '"':  # doubled quote (older tshark)
                    buf.append('"')
                    i += 2
                    continue
                in_quotes = False
            else:
                buf.append(ch)
        elif ch == '"' and not buf:
            in_quotes = True
        elif ch == separator:
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    fields.append("".join(buf))
    return fields


def _first_occurrence(value: str) -> str:
    """First value of a field that ``-E occurrence=a`` joined with commas."""
    return value.split(",", 1)[0].strip() if value else ""


def _parse_port(value: str) -> int:
    """Parse a port field (first occurrence); 0 when absent or malformed."""
    first = _first_occurrence(value)
    return int(first) if first.isdigit() else 0


def _parse_frame_number(value: str) -> int | None:
    """Positive ``frame.number``; missing or malformed values stay unset."""
    first = _first_occurrence(value)
    if not first.isdigit():
        return None
    number = int(first)
    return number if number > 0 else None


def _parse_epoch(value: str) -> datetime | None:
    """Parse ``frame.time_epoch`` (first occurrence) into an aware UTC datetime."""
    first = _first_occurrence(value)
    if not first:
        return None
    try:
        return datetime.fromtimestamp(float(first), tz=UTC)
    except (ValueError, OverflowError, OSError):
        return None


def _parse_tshark_cert_line(line: str) -> dict[str, Any] | None:
    """Parse one tshark certificate line into endpoint and DER fields.

    The display filter matches the frame *carrying* the Certificate handshake
    message, which the server sends to the client: the frame's source address
    and source port are the TLS server, and ``tcp.dstport`` is the client's
    ephemeral port. A Certificate frame travelling towards a well-known port is
    a client certificate (mutual TLS), and its endpoints are kept the other way
    round so ``server_ip``/``server_port`` always describe the server.

    ``-E occurrence=a`` joins a certificate chain into one comma-separated field
    (leaf first); only the leaf is returned, with the chain length.

    Args:
        line: One raw output line (quoted or unquoted fields).

    Returns:
        Dict with ``cert_der`` (bytes), ``chain_length``, ``server_ip``,
        ``server_port``, ``client_ip``, ``cert_role``, ``server_name`` and
        ``observed_at``; None when the line carries no certificate.

    Raises:
        ValueError: If the certificate field is not valid hex.
    """
    parts = _split_tshark_fields(line)
    if len(parts) < 5:
        return None

    def get(name: str) -> str:
        idx = _FIELD_INDEX[name]
        return parts[idx] if idx < len(parts) else ""

    chain = [c for c in (h.strip() for h in get("tls.handshake.certificate").split(",")) if c]
    if not chain:
        return None
    cert_der = bytes.fromhex(chain[0].replace(":", "").replace(" ", ""))

    sender_ip = _first_occurrence(get("ip.src")) or _first_occurrence(get("ipv6.src"))
    receiver_ip = _first_occurrence(get("ip.dst")) or _first_occurrence(get("ipv6.dst"))
    sender_port = _parse_port(get("tcp.srcport"))
    receiver_port = _parse_port(get("tcp.dstport"))

    # Towards a well-known port from a non-well-known (or unreported) one: the
    # sender is the client presenting its own certificate.
    from_client = 0 < receiver_port <= WELL_KNOWN_PORT_MAX and not 0 < sender_port <= WELL_KNOWN_PORT_MAX
    if from_client:
        server_ip, server_port, client_ip, role = receiver_ip, receiver_port, sender_ip, "client"
        client_port = sender_port
    else:
        server_ip, server_port, client_ip, role = sender_ip, sender_port, receiver_ip, "server"
        client_port = receiver_port

    return {
        "cert_der": cert_der,
        "chain_length": len(chain),
        "server_ip": server_ip,
        "server_port": server_port,
        "client_ip": client_ip,
        "client_port": client_port,
        "cert_role": role,
        "server_name": _first_occurrence(get("tls.handshake.extensions_server_name")),
        "observed_at": _parse_epoch(get("frame.time_epoch")),
        "frame_number": _parse_frame_number(get("frame.number")),
    }


def certificate_from_tshark_line(line: str, *, reference_time: datetime | None = None) -> Certificate | None:
    """Parse one tshark certificate line into an analyzed ``Certificate``.

    Args:
        line: One ``-T fields`` line (quoted or unquoted). Extra trailing fields
            are ignored, so a fused TLS+carve line can be passed through.
        reference_time: Moment to judge certificate validity against.

    Returns:
        The leaf certificate, or None when the line carries none.

    Raises:
        ValueError: The certificate field is present but not valid hex.
    """
    parsed = _parse_tshark_cert_line(line.rstrip("\r\n"))
    if parsed is None:
        return None
    cert_bytes = parsed["cert_der"]
    cert_info = _parse_cert_with_cryptography(cert_bytes)
    cert = Certificate(
        serial=cert_info.get("serial", ""),
        subject_cn=cert_info.get("subject_cn", ""),
        subject_o=cert_info.get("subject_o", ""),
        issuer_cn=cert_info.get("issuer_cn", ""),
        issuer_o=cert_info.get("issuer_o", ""),
        not_before=cert_info.get("not_before"),
        not_after=cert_info.get("not_after"),
        fingerprint_sha256=hashlib.sha256(cert_bytes).hexdigest(),
        fingerprint_sha1=hashlib.sha1(cert_bytes).hexdigest(),
        sans=cert_info.get("sans", []),
        key_type=cert_info.get("key_type", ""),
        key_bits=cert_info.get("key_bits", 0),
        signature_algorithm=cert_info.get("sig_alg", ""),
        server_name=parsed["server_name"],
        src_ip=parsed["client_ip"],
        src_port=parsed["client_port"],
        dst_ip=parsed["server_ip"],
        dst_port=parsed["server_port"],
        observed_at=parsed["observed_at"],
        cert_role=parsed["cert_role"],
        chain_length=parsed["chain_length"],
        frame_number=parsed.get("frame_number"),
    )
    _analyze_certificate(cert, reference_time=reference_time)
    return cert


def extract_certificates_tshark(
    pcap_path: str | Path,
    phase: PhaseHandle | None = None,
    reference_time: datetime | None = None,
) -> list[Certificate]:
    """
    Extract certificates from PCAP using tshark.

    Args:
        pcap_path: Path to PCAP file
        phase: PhaseHandle for progress updates
        reference_time: Moment to judge certificate validity against. Defaults to
            each certificate's own frame time, so an old capture is not reported
            as full of expired certificates.

    Returns:
        List of Certificate objects (leaf certificates, one per Certificate frame)
    """
    tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
    if not tshark:
        logger.error("tshark not found")
        return []

    pcap_path = Path(pcap_path)
    if not pcap_path.exists():
        logger.error("PCAP file not found: %s", pcap_path)
        return []

    if phase:
        phase.set(10, "Extracting TLS certificates...")

    field_args = []
    for f in TSHARK_CERT_FIELDS:
        field_args.extend(["-e", f])

    cmd = [
        tshark,
        "-n",
        "-r",
        str(pcap_path),
        "-Y",
        "tls.handshake.certificate",
        "-T",
        "fields",
        "-E",
        "separator=|",
        "-E",
        "quote=d",
        "-E",
        "occurrence=a",
        *field_args,
    ]

    certificates: list[Certificate] = []
    parse_failures = 0
    lines_read = 0
    i = -1

    def _consume_line(raw_line: str) -> None:
        nonlocal parse_failures, lines_read, i
        lines_read += 1
        i += 1
        if phase and i % 10 == 0:
            # Total line count is unknown while streaming: capped monotone progression.
            phase.set(min(70, 10 + i // 10), f"Processing certificate {i + 1}...")
        try:
            cert = certificate_from_tshark_line(raw_line, reference_time=reference_time)
        except Exception as e:
            # A line tshark emitted for a Certificate frame that we cannot
            # parse is lost evidence, not noise: count it and say so below.
            parse_failures += 1
            logger.debug("Failed to parse certificate line: %s", e)
            return
        if cert is not None:
            certificates.append(cert)

    def _consume_timeout_output(exc: subprocess.TimeoutExpired) -> None:
        if lines_read > 0 or not exc.output:
            return
        partial = exc.output.decode("utf-8", errors="replace") if isinstance(exc.output, bytes) else exc.output
        for raw_line in partial.splitlines():
            _consume_line(raw_line)

    timeout_s = C.TLS_EXTRACT_TIMEOUT_SECONDS
    timed_out = threading.Event()
    stderr_lines: list[str] = []

    try:
        # Stream stdout line by line: each line can carry hex-encoded DER
        # certificates, so buffering the full output is the largest allocation
        # in the pipeline on TLS-heavy captures.
        argv, env = parser_command(cmd)
        proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except subprocess.TimeoutExpired as exc:
        timed_out.set()
        _consume_timeout_output(exc)
        proc = None
    except Exception as e:
        logger.error("Failed to run tshark: %s", e)
        return CertificateResults([], timed_out=False)

    stderr_thread: threading.Thread | None = None
    if proc is not None:

        def _kill() -> None:
            timed_out.set()
            proc.kill()

        watchdog = threading.Timer(timeout_s, _kill)
        watchdog.daemon = True
        watchdog.start()

        # Drain stderr on a daemon thread so a chatty tshark can't fill the OS pipe
        # buffer and stall the stdout loop; the collected text feeds the rc!=0 warning.
        def _drain_stderr() -> None:
            try:
                for err_line in cast("IO[str]", proc.stderr):
                    stderr_lines.append(err_line)
            except (OSError, ValueError):  # pragma: no cover - pipe closed during kill
                pass

        if proc.stderr is not None:
            stderr_thread = threading.Thread(target=_drain_stderr, name="tls-stderr-drain", daemon=True)
            stderr_thread.start()

        try:
            for raw_line in cast("IO[str]", proc.stdout):
                _consume_line(raw_line)

            # Watchdog is still armed here, so a child that closed stdout but
            # refuses to exit is killed rather than hanging the pool thread.
            proc.wait()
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
                    logger.debug("Could not reap the stopped certificate extractor process")

        # The process is dead here (waited or killed), so stderr has hit EOF and the
        # drain thread is finishing; the timeout is a guard against pathological pipes.
        if stderr_thread is not None:
            stderr_thread.join(timeout=5)

    if timed_out.is_set():
        logger.warning(
            "tshark timed out during certificate extraction after %ss; keeping %d parsed certificate(s)",
            timeout_s,
            len(certificates),
        )
        if phase:
            phase.set(80, f"Timed out (found {len(certificates)} certificates)")
        return CertificateResults(certificates, timed_out=True)

    # A killed process exits non-zero and tshark sometimes writes warnings to
    # stderr with rc=0, so only treat a non-zero rc as failure when it produced
    # no parseable certificates at all.
    if proc is not None and proc.returncode != 0 and not certificates:
        logger.warning("tshark returned %s: %s", proc.returncode, "".join(stderr_lines).strip())
        return CertificateResults([], timed_out=False)

    if parse_failures:
        logger.warning(
            "Could not parse %d of %d tshark certificate line(s)", parse_failures, parse_failures + len(certificates)
        )

    if phase:
        phase.set(80, f"Found {len(certificates)} certificates")

    return CertificateResults(certificates, scan_complete=proc is not None and proc.returncode == 0)


def _parse_cert_with_cryptography(cert_der: bytes) -> dict[str, Any]:
    """
    Parse certificate details using the cryptography library.

    Args:
        cert_der: DER-encoded certificate bytes

    Returns:
        Dictionary with parsed certificate fields
    """
    result: dict[str, Any] = {}

    if not HAS_CRYPTOGRAPHY:
        return _parse_cert_with_openssl_fallback(cert_der)

    try:
        cert = x509.load_der_x509_certificate(cert_der)

        # Extract subject attributes
        subject_attrs = {attr.oid._name: attr.value for attr in cert.subject}
        result["subject_cn"] = subject_attrs.get("commonName", "")
        result["subject_o"] = subject_attrs.get("organizationName", "")

        # Extract issuer attributes
        issuer_attrs = {attr.oid._name: attr.value for attr in cert.issuer}
        result["issuer_cn"] = issuer_attrs.get("commonName", "")
        result["issuer_o"] = issuer_attrs.get("organizationName", "")

        # Serial number
        result["serial"] = format(cert.serial_number, "x")

        # Validity dates (already timezone-aware in cryptography >= 42.0)
        try:
            result["not_before"] = cert.not_valid_before_utc
            result["not_after"] = cert.not_valid_after_utc
        except AttributeError:
            # Fallback for older cryptography versions
            result["not_before"] = cert.not_valid_before.replace(tzinfo=UTC)
            result["not_after"] = cert.not_valid_after.replace(tzinfo=UTC)

        # Key info
        public_key = cert.public_key()
        if isinstance(public_key, rsa.RSAPublicKey):
            result["key_type"] = "RSA"
            result["key_bits"] = public_key.key_size
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            result["key_type"] = "EC"
            result["key_bits"] = public_key.key_size

        # Signature algorithm
        result["sig_alg"] = cert.signature_algorithm_oid._name

        # Subject Alternative Names
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            dns_names = san_ext.value.get_values_for_type(x509.DNSName)
            result["sans"] = list(dns_names)
        except x509.ExtensionNotFound:
            result["sans"] = []

    except ValueError as e:
        logger.debug("Invalid certificate format: %s, falling back to openssl", e)
        return _parse_cert_with_openssl_fallback(cert_der)
    except TypeError as e:
        logger.debug("Certificate data type error: %s, falling back to openssl", e)
        return _parse_cert_with_openssl_fallback(cert_der)
    except Exception as e:
        logger.warning("Unexpected certificate parsing error: %s", e)
        return _parse_cert_with_openssl_fallback(cert_der)

    return result


def _parse_cert_with_openssl_fallback(cert_der: bytes) -> dict[str, Any]:
    """
    Fallback: Parse certificate details using openssl subprocess.

    Args:
        cert_der: DER-encoded certificate bytes

    Returns:
        Dictionary with parsed certificate fields
    """
    result: dict[str, Any] = {}

    try:
        argv, env = parser_command(["openssl", "x509", "-inform", "DER", "-noout", "-text"])
        proc = subprocess.run(
            argv,
            env=env,
            input=cert_der,
            capture_output=True,
            timeout=10,
        )

        if proc.returncode != 0:
            return result

        text = proc.stdout.decode("utf-8", errors="ignore")

        # Parse Subject
        subject_match = re.search(r"Subject: (.+)", text)
        if subject_match:
            subject = subject_match.group(1)
            cn_match = re.search(r"CN\s*=\s*([^,/]+)", subject)
            o_match = re.search(r"O\s*=\s*([^,/]+)", subject)
            result["subject_cn"] = cn_match.group(1).strip() if cn_match else ""
            result["subject_o"] = o_match.group(1).strip() if o_match else ""

        # Parse Issuer
        issuer_match = re.search(r"Issuer: (.+)", text)
        if issuer_match:
            issuer = issuer_match.group(1)
            cn_match = re.search(r"CN\s*=\s*([^,/]+)", issuer)
            o_match = re.search(r"O\s*=\s*([^,/]+)", issuer)
            result["issuer_cn"] = cn_match.group(1).strip() if cn_match else ""
            result["issuer_o"] = o_match.group(1).strip() if o_match else ""

        # Parse Serial
        serial_match = re.search(r"Serial Number:\s*\n?\s*([0-9a-fA-F:]+)", text)
        if serial_match:
            result["serial"] = serial_match.group(1).replace(":", "").lower()

        # Parse Validity
        not_before_match = re.search(r"Not Before:\s*(.+)", text)
        not_after_match = re.search(r"Not After\s*:\s*(.+)", text)
        if not_before_match:
            result["not_before"] = parse_datetime(not_before_match.group(1))
        if not_after_match:
            result["not_after"] = parse_datetime(not_after_match.group(1))

        # Parse Key info
        key_match = re.search(r"Public Key Algorithm:\s*(\w+)", text)
        if key_match:
            result["key_type"] = key_match.group(1)

        bits_match = re.search(r"(?:Public-Key|RSA Public-Key):\s*\((\d+) bit\)", text)
        if bits_match:
            result["key_bits"] = int(bits_match.group(1))

        # Parse Signature Algorithm
        sig_match = re.search(r"Signature Algorithm:\s*(\S+)", text)
        if sig_match:
            result["sig_alg"] = sig_match.group(1)

        # Parse SANs
        san_match = re.search(r"Subject Alternative Name:\s*\n(.+?)(?:\n\s*\n|\Z)", text, re.DOTALL)
        if san_match:
            san_text = san_match.group(1)
            dns_names = re.findall(r"DNS:([^,\s]+)", san_text)
            result["sans"] = dns_names

    except Exception as e:
        logger.debug("OpenSSL parsing failed: %s", e)

    return result


def _analyze_certificate(cert: Certificate, reference_time: datetime | None = None) -> None:
    """
    Analyze certificate for security issues.

    Updates cert.risk_score and cert.risk_reasons in place.

    Args:
        cert: Certificate to analyze.
        reference_time: Moment validity is judged against. Defaults to the frame
            time the certificate was observed at (``cert.observed_at``); wall-clock
            time is used only when neither is available.
    """
    if reference_time is not None:
        now = reference_time if reference_time.tzinfo else reference_time.replace(tzinfo=UTC)
        cert.validity_reference = "explicit"
    elif cert.observed_at is not None:
        now = cert.observed_at
        cert.validity_reference = "capture"
    else:
        now = datetime.now(UTC)
        cert.validity_reference = "now"
    reasons = []
    score = 0.0

    # Check self-signed
    if cert.subject_cn and cert.issuer_cn:
        if cert.subject_cn.lower() == cert.issuer_cn.lower():
            cert.is_self_signed = True
            score += 0.3
            reasons.append("self-signed")
    elif cert.subject_o and cert.issuer_o and cert.subject_o.lower() == cert.issuer_o.lower():
        cert.is_self_signed = True
        score += 0.3
        reasons.append("self-signed")

    # Check validity period
    if cert.not_after:
        if cert.not_after < now:
            cert.is_expired = True
            score += 0.4
            reasons.append("expired")
        else:
            cert.days_until_expiry = (cert.not_after - now).days
            if cert.days_until_expiry < EXPIRY_WARNING_DAYS:
                score += 0.1
                reasons.append(f"expires in {cert.days_until_expiry} days")

    if cert.not_before and cert.not_before > now:
        cert.is_not_yet_valid = True
        score += 0.4
        reasons.append("not yet valid")

    # Check validity duration (very long = suspicious)
    if cert.not_before and cert.not_after:
        duration = (cert.not_after - cert.not_before).days
        if duration > LONG_VALIDITY_DAYS:
            score += 0.2
            reasons.append(f"unusually long validity ({duration} days)")

    # Check weak key
    if cert.key_bits > 0 and (
        cert.key_type.lower() == "rsa"
        and cert.key_bits < WEAK_RSA_KEY_BITS
        or cert.key_type.lower() in ("ec", "ecdsa")
        and cert.key_bits < WEAK_EC_KEY_BITS
    ):
        score += 0.3
        reasons.append(f"weak {cert.key_type} key ({cert.key_bits} bits)")

    # Check weak signature algorithm
    weak_sigs = ["md5", "sha1"]
    if cert.signature_algorithm and any(weak in cert.signature_algorithm.lower() for weak in weak_sigs):
        score += 0.2
        reasons.append(f"weak signature ({cert.signature_algorithm})")

    # Check suspicious CN patterns
    if cert.subject_cn:
        cn_lower = cert.subject_cn.lower()
        # IP address as CN
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", cn_lower):
            score += 0.1
            reasons.append("IP address as CN")
        # Wildcard without domain
        if cn_lower == "*":
            score += 0.3
            reasons.append("wildcard-only CN")
        # Common malware patterns
        suspicious_patterns = ["localhost", "test", "example", "selfsigned", "dummy"]
        if any(p in cn_lower for p in suspicious_patterns):
            score += 0.2
            reasons.append("suspicious CN pattern")

    cert.risk_score = min(score, 1.0)
    cert.risk_reasons = reasons


def extract_from_zeek_ssl(zeek_tables: dict[str, pd.DataFrame]) -> list[dict[str, Any]]:
    """
    Extract certificate info from Zeek ssl.log.

    This provides less detail than full extraction but is faster.

    Args:
        zeek_tables: Dictionary of Zeek log DataFrames

    Returns:
        List of certificate summary dicts
    """
    ssl_df = zeek_tables.get("ssl.log")
    if ssl_df is None or ssl_df.empty:
        return []

    from app.services.lineage import _float_or_none, clean_uid

    certs = []
    # to_dict("records") is much faster than iterrows(); the body only uses
    # row.get(...), which behaves identically on dicts (NaN values still
    # stringify to "nan" and non-numeric ports still raise into the except).
    for row in ssl_df.to_dict(orient="records"):
        try:
            cert = {
                "src": str(row.get("id.orig_h", row.get("id_orig_h", ""))),
                "dst": str(row.get("id.resp_h", row.get("id_resp_h", ""))),
                "port": int(row.get("id.resp_p", row.get("id_resp_p", 0))),
                "client_port": row.get("id.orig_p", row.get("id_orig_p")),
                "server_name": str(row.get("server_name", "")),
                "subject": str(row.get("subject", "")),
                "issuer": str(row.get("issuer", "")),
                "not_valid_before": str(row.get("not_valid_before", "")),
                "not_valid_after": str(row.get("not_valid_after", "")),
                "validation_status": str(row.get("validation_status", "")),
                "version": str(row.get("version", "")),
                "cipher": str(row.get("cipher", "")),
                "curve": str(row.get("curve", "")),
            }
            uid = clean_uid(row.get("uid"))
            if uid:
                cert["uid"] = uid
            ts = _float_or_none(row.get("ts"))
            if ts is not None:
                cert["ts"] = ts

            # Check for issues
            issues = []
            validation = cert["validation_status"]
            if validation and validation != "-":
                if "self signed" in validation.lower():
                    issues.append("self-signed")
                if "expired" in validation.lower():
                    issues.append("expired")
                if "unable to verify" in validation.lower():
                    issues.append("unverified")

            cert["issues"] = issues
            cert["has_issues"] = len(issues) > 0

            if cert["subject"] and cert["subject"] != "-":
                certs.append(cert)

        except Exception as e:
            logger.debug("Failed to parse SSL log row: %s", e)
            continue

    return certs


def _zeek_certificate_alerts(
    zeek_certs: list[dict[str, Any]], seen: set[tuple[str, str]]
) -> tuple[list[dict[str, Any]], bool]:
    """Alerts from Zeek ssl.log validation results not already covered by tshark.

    Args:
        zeek_certs: Entries from ``extract_from_zeek_ssl``.
        seen: ``(alert type, server ip)`` pairs already alerted; updated in place.

    Returns:
        Additional alerts and whether the finding limit omitted a new alert.
    """
    alerts: list[dict[str, Any]] = []
    for entry in zeek_certs:
        dst = entry.get("dst", "")
        for issue, alert_type, severity in (("self-signed", "self_signed", "medium"), ("expired", "expired", "low")):
            if issue not in entry.get("issues", []) or not dst or (alert_type, dst) in seen:
                continue
            if len(seen) == MAX_CERTIFICATE_ALERTS:
                return alerts, True
            seen.add((alert_type, dst))
            server_name = entry.get("server_name", "")
            alert = {
                "type": alert_type,
                "severity": severity,
                "cert": server_name if server_name and server_name not in ("-", "nan") else entry.get("subject", ""),
                "dst_ip": dst,
                "dst_port": entry.get("port", 0),
                "server_name": server_name,
                "fingerprint_sha256": "",
                "timestamp": None,
                "source": "zeek",
            }
            from app.services.lineage import evidence_for_zeek_ssl

            evidence = evidence_for_zeek_ssl(entry)
            if evidence:
                alert["evidence"] = [evidence]
            alerts.append(alert)
    return alerts, False


# Fields the certificate analyzer needs before it can skip the deep tshark
# read. Stock Zeek 9 x509.log stores a SHA-256 fingerprint (``X509::hash_function``
# defaults to ``sha256_hash``) but ssl.log has the connection timestamp, not the
# Certificate frame's ``frame.time_epoch``. The first missing column is the reason
# deep extraction still runs. Order is the order the reason is reported.
ZEEK_TLS_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "ssl.log": (
        "frame.time_epoch",
        "frame.number",
        "fingerprint_sha256",
        "id.orig_h",
        "id.resp_h",
        "id.resp_p",
        "server_name",
        "cert_role",
        "chain_length",
    ),
    "x509.log": (
        "fingerprint",
        "fingerprint_sha1",
        "certificate.subject",
        "certificate.issuer",
        "certificate.serial",
        "certificate.not_valid_before",
        "certificate.not_valid_after",
        "certificate.key_type",
        "certificate.key_length",
        "certificate.sig_alg",
        "san.dns",
    ),
}


def _zeek_text(value: Any) -> str:
    """Zeek cell as text, treating unset markers and NaN as empty."""
    if value is None or isinstance(value, bool):
        return "" if value is None else ("T" if value else "")
    if isinstance(value, float):
        if value != value:  # NaN
            return ""
        return str(value).strip()
    text = str(value).strip()
    if text.lower() in {"", "-", "nan", "(empty)", "none"}:
        return ""
    return text


def _zeek_int(value: Any) -> int:
    text = _zeek_text(value)
    if not text:
        return 0
    try:
        number = float(text)
        return int(number) if number.is_integer() else 0
    except (OverflowError, ValueError):
        return 0


def _zeek_time(value: Any) -> datetime | None:
    text = _zeek_text(value)
    if not text:
        return None
    parsed = _parse_epoch(text)
    return parsed if parsed is not None else parse_datetime(text)


def _zeek_name(value: Any) -> tuple[str, str] | None:
    """Read unambiguous CN and O values from Zeek's RFC 2253 name."""
    if not HAS_CRYPTOGRAPHY or not isinstance(value, str):
        return None
    try:
        name = x509.Name.from_rfc4514_string(value)
    except ValueError:
        return None
    cn = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    org = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if len(cn) > 1 or len(org) > 1:
        # The rendering cannot guarantee the attribute order used by the
        # DER parser when a scoring attribute occurs more than once.
        return None
    # RFC 4514 COMMON_NAME and ORGANIZATION_NAME are text attributes.
    return cast("tuple[str, str]", (cn[0].value if cn else "", org[0].value if org else ""))


def _fingerprint_text(value: Any) -> str:
    return _zeek_text(value).lower().replace(":", "").replace(" ", "")


def _zeek_sans(value: Any) -> list[str]:
    names = value if isinstance(value, (list, tuple)) else _zeek_text(value).split(",")
    return [name for item in names if (name := _zeek_text(item))]


def deep_certificate_extraction_reason(zeek_tables: dict[str, pd.DataFrame] | None) -> str | None:
    """Explain why deep extraction is needed for the existing certificate output.

    Args:
        zeek_tables: Loaded Zeek logs, or None when Zeek did not run.

    Returns:
        A stable reason code for incomplete or incompatible evidence, or None
        when both logs can provide certificate records and packet lineage.
    """
    from app.pipeline.zeek import ATTR_BAD_LINES, ATTR_TRUNCATED

    if not zeek_tables:
        return "zeek-tables-absent" if zeek_tables is None else "missing-log:ssl.log"
    for log_name, columns in ZEEK_TLS_REQUIRED_FIELDS.items():
        frame = zeek_tables.get(log_name)
        if not isinstance(frame, pd.DataFrame):
            return f"missing-log:{log_name}"
        if frame.attrs.get(ATTR_TRUNCATED) or frame.attrs.get(ATTR_BAD_LINES):
            return f"incomplete-log:{log_name}"
        for column in columns:
            if column not in frame.columns:
                return f"missing-field:{log_name}:{column}"
    fingerprints = {_fingerprint_text(value) for value in zeek_tables["x509.log"]["fingerprint"]}
    referenced = {_fingerprint_text(value) for value in zeek_tables["ssl.log"]["fingerprint_sha256"]}
    if any(not re.fullmatch(r"[0-9a-f]{64}", fingerprint) for fingerprint in fingerprints | referenced):
        return "fingerprint-not-sha256"
    if not referenced <= fingerprints:
        return "leaf-certificate-not-found"
    validators: dict[str, dict[str, Callable[[Any], object]]] = {
        "ssl.log": {
            "frame.time_epoch": _zeek_time,
            "frame.number": lambda value: _zeek_int(value) > 0,
            "id.orig_h": _zeek_text,
            "id.resp_h": _zeek_text,
            "id.resp_p": lambda value: 0 < _zeek_int(value) <= 65535,
            "cert_role": lambda value: _zeek_text(value) in {"server", "client"},
            "chain_length": lambda value: _zeek_int(value) > 0,
        },
        "x509.log": {
            "fingerprint_sha1": lambda value: re.fullmatch(r"[0-9a-f]{40}", _fingerprint_text(value)),
            "certificate.serial": lambda value: re.fullmatch(r"[0-9a-f]+", _fingerprint_text(value)),
            "certificate.not_valid_before": _zeek_time,
            "certificate.not_valid_after": _zeek_time,
            "certificate.sig_alg": _zeek_text,
        },
    }
    for log_name, field_validators in validators.items():
        for column, validate in field_validators.items():
            if any(not validate(value) for value in zeek_tables[log_name][column]):
                return f"invalid-field:{log_name}:{column}"
    for column in ("certificate.subject", "certificate.issuer"):
        if any(_zeek_name(value) is None for value in zeek_tables["x509.log"][column]):
            return f"invalid-field:x509.log:{column}"
    for key_type, key_length in zeek_tables["x509.log"][["certificate.key_type", "certificate.key_length"]].itertuples(
        index=False, name=None
    ):
        if isinstance(key_type, str) and not key_type and _zeek_int(key_length) == 0 and _zeek_text(key_length) == "0":
            # The DER parser leaves key details empty for types it does not score.
            continue
        if _zeek_text(key_type).upper() not in {"RSA", "EC"} or _zeek_int(key_length) <= 0:
            return "invalid-field:x509.log:certificate-key"
    return None


def certificates_from_zeek(
    zeek_tables: dict[str, pd.DataFrame], reference_time: datetime | None = None
) -> CertificateResults:
    """Build analyzed certificates from Zeek rows that passed the coverage check.

    Args:
        zeek_tables: Tables for which ``deep_certificate_extraction_reason`` is None.
        reference_time: Moment to judge certificate validity against.

    Returns:
        One certificate per ssl.log row whose ``fingerprint_sha256`` is in x509.log.
    """
    from app.services.lineage import clean_uid

    by_fingerprint: dict[str, dict[str, Any]] = {}
    for row in zeek_tables["x509.log"].to_dict(orient="records"):
        fingerprint = _fingerprint_text(row.get("fingerprint"))
        if fingerprint:
            by_fingerprint[fingerprint] = row
            row["certificate.subject"] = _zeek_name(row["certificate.subject"])
            row["certificate.issuer"] = _zeek_name(row["certificate.issuer"])
    certificates: list[Certificate] = []
    for row in zeek_tables["ssl.log"].to_dict(orient="records"):
        fingerprint = _fingerprint_text(row.get("fingerprint_sha256"))
        info = by_fingerprint.get(fingerprint)
        if info is None:
            continue
        cert = Certificate(
            serial=_fingerprint_text(info["certificate.serial"]).lstrip("0") or "0",
            subject_cn=info["certificate.subject"][0],
            subject_o=info["certificate.subject"][1],
            issuer_cn=info["certificate.issuer"][0],
            issuer_o=info["certificate.issuer"][1],
            not_before=_zeek_time(info.get("certificate.not_valid_before")),
            not_after=_zeek_time(info.get("certificate.not_valid_after")),
            fingerprint_sha256=fingerprint,
            fingerprint_sha1=_fingerprint_text(info.get("fingerprint_sha1")),
            sans=_zeek_sans(info["san.dns"]),
            key_type=_zeek_text(info["certificate.key_type"]).upper(),
            key_bits=_zeek_int(info.get("certificate.key_length")),
            signature_algorithm=_zeek_text(info.get("certificate.sig_alg")),
            server_name=_zeek_text(row.get("server_name")),
            src_ip=_zeek_text(row.get("id.orig_h")),
            src_port=_zeek_int(row.get("id.orig_p")),
            dst_ip=_zeek_text(row.get("id.resp_h")),
            dst_port=_zeek_int(row.get("id.resp_p")),
            observed_at=_zeek_time(row.get("frame.time_epoch")),
            cert_role=_zeek_text(row["cert_role"]),
            chain_length=_zeek_int(row["chain_length"]),
            frame_number=_zeek_int(row["frame.number"]),
            source="zeek",
            zeek_uid=clean_uid(row.get("uid")),
        )
        _analyze_certificate(cert, reference_time=reference_time)
        certificates.append(cert)
    return CertificateResults(sorted(certificates, key=lambda cert: cert.frame_number or 0))


def analyze_certificates(
    pcap_path: str | Path | None = None,
    zeek_tables: dict[str, pd.DataFrame] | None = None,
    phase: PhaseHandle | None = None,
    reference_time: datetime | None = None,
    extracted: list[Certificate] | None = None,
) -> dict[str, Any]:
    """
    Comprehensive certificate analysis.

    Args:
        pcap_path: Path to PCAP file (for full extraction)
        zeek_tables: Zeek log tables (for quick extraction)
        phase: PhaseHandle for progress updates
        reference_time: Moment to judge certificate validity against; defaults to
            each certificate's frame time in the capture.
        extracted: Certificates already read by the fused tshark pass. When set,
            this function does not start another tshark.

    Returns:
        Dictionary with certificate analysis results. ``alerts`` holds aggregate
        counters; ``certificate_alerts`` keeps service-level evidence for the
        admitted (alert type, server) findings. ``certificate_alerts_truncated``
        reports when the finding limit omitted additional findings. In
        ``certificates``, ``dst_ip`` / ``dst_port`` (duplicated as ``server_ip`` /
        ``server_port``) are the TLS server and ``client_ip`` the client.
    """
    if phase and phase.should_skip():
        phase.done("Certificate analysis skipped.")
        return {"skipped": True}

    if phase:
        phase.set(5, "Starting certificate analysis...")

    # Prefer certificates already read by the fused pass, then Zeek when ssl.log
    # and x509.log carry every field named in ZEEK_TLS_REQUIRED_FIELDS. Deep
    # tshark extraction runs only for the reason deep_certificate_extraction_reason
    # returns, or when a fused session is active.
    certificates: list[Certificate] = []
    if extracted is not None:
        certificates = extracted
    else:
        from app.pipeline.tshark_fused import current_fused_session

        session = current_fused_session()
        if session is not None:
            session.run_once()
            if session.tls_skipped:
                if phase:
                    phase.done("Certificate analysis skipped.")
                return {"skipped": True}
            certificates = session.certificates
        elif deep_certificate_extraction_reason(zeek_tables) is None and zeek_tables is not None:
            certificates = certificates_from_zeek(zeek_tables, reference_time=reference_time)
        elif pcap_path:
            certificates = extract_certificates_tshark(pcap_path, phase, reference_time=reference_time)
    tls_timed_out = bool(getattr(certificates, "timed_out", False))

    # Fall back to Zeek ssl.log if no full extraction
    zeek_certs = []
    if zeek_tables:
        if phase:
            phase.set(85, "Extracting from Zeek ssl.log...")
        zeek_certs = extract_from_zeek_ssl(zeek_tables)

    # The Certificate frame never carries the SNI (that is in the ClientHello), so
    # borrow the server name Zeek recorded for the same server endpoint.
    zeek_names = {
        (z["dst"], z["port"]): z["server_name"]
        for z in zeek_certs
        if z.get("server_name") and z["server_name"] not in ("-", "nan")
    }

    # Deduplicate by fingerprint, remembering every server that presented it.
    # Observations stay per server so a later alert does not inherit the first frame.
    unique_certs = []
    seen_fingerprints = set()
    servers_by_fp: dict[str, list[str]] = {}
    observations_by_fp: dict[str, list[dict[str, Any]]] = {}
    truncated_fps: set[str] = set()
    for c in certificates:
        if not c.server_name:
            c.server_name = zeek_names.get((c.dst_ip, c.dst_port), "")
        servers = servers_by_fp.setdefault(c.fingerprint_sha256, [])
        if c.cert_role == "server" and c.dst_ip and c.dst_ip not in servers and len(servers) < MAX_SERVER_IPS_PER_CERT:
            servers.append(c.dst_ip)
        if c.cert_role == "server" and c.dst_ip:
            bucket = observations_by_fp.setdefault(c.fingerprint_sha256, [])
            if len(bucket) >= MAX_CERT_OBSERVATIONS:
                truncated_fps.add(c.fingerprint_sha256)
            else:
                observed: dict[str, Any] = {"server_ip": c.dst_ip, "port": c.dst_port, "client_ip": c.src_ip}
                if type(c.frame_number) is int and c.frame_number > 0:
                    observed["frame_number"] = c.frame_number
                if c.observed_at is not None:
                    observed["epoch"] = c.observed_at.timestamp()
                bucket.append(observed)
        if c.fingerprint_sha256 not in seen_fingerprints:
            unique_certs.append(c)
            seen_fingerprints.add(c.fingerprint_sha256)

    # Build summary
    self_signed_count = len({c.fingerprint_sha256 for c in certificates if c.is_self_signed})
    expired_count = len({c.fingerprint_sha256 for c in certificates if c.is_expired})
    not_yet_valid_count = len({c.fingerprint_sha256 for c in certificates if c.is_not_yet_valid})
    high_risk_count = len({c.fingerprint_sha256 for c in certificates if c.risk_score >= HIGH_RISK_SCORE_THRESHOLD})

    cert_dicts = [
        {
            "subject_cn": c.subject_cn,
            "subject_o": c.subject_o,
            "issuer_cn": c.issuer_cn,
            "issuer_o": c.issuer_o,
            "serial": c.serial,
            "not_before": c.not_before.isoformat() if c.not_before else "",
            "not_after": c.not_after.isoformat() if c.not_after else "",
            "fingerprint_sha256": c.fingerprint_sha256,
            "fingerprint_sha1": c.fingerprint_sha1,
            "sans": c.sans[:MAX_SANS_DISPLAY],
            "key_type": c.key_type,
            "key_bits": c.key_bits,
            "signature_algorithm": c.signature_algorithm,
            "server_name": c.server_name,
            "dst_ip": c.dst_ip,
            "dst_port": c.dst_port,
            "is_self_signed": c.is_self_signed,
            "is_expired": c.is_expired,
            "is_not_yet_valid": c.is_not_yet_valid,
            "days_until_expiry": c.days_until_expiry,
            "risk_score": c.risk_score,
            "risk_reasons": c.risk_reasons,
            # Explicit endpoint roles (dst_ip/dst_port above are the server too)
            "server_ip": c.dst_ip,
            "server_port": c.dst_port,
            "client_ip": c.src_ip,
            "server_ips": list(servers_by_fp.get(c.fingerprint_sha256, [])),
            "cert_role": c.cert_role,
            "chain_length": c.chain_length,
            "observed_at": c.observed_at.isoformat() if c.observed_at else "",
            "validity_reference": c.validity_reference,
            "server_observations": list(observations_by_fp.get(c.fingerprint_sha256, [])),
            "server_observations_cap": MAX_CERT_OBSERVATIONS,
            "server_observations_truncated": c.fingerprint_sha256 in truncated_fps,
        }
        for c in unique_certs
    ]
    for cert, payload in zip(unique_certs, cert_dicts, strict=True):
        if type(cert.frame_number) is int and cert.frame_number > 0:
            payload["frame_number"] = cert.frame_number

    alerted: set[tuple[str, str]] = set()
    certificate_alerts, observed_alerts_truncated = _observed_certificate_alerts(certificates, zeek_certs, alerted)
    fallback_alerts, fallback_alerts_truncated = _zeek_certificate_alerts(zeek_certs, alerted)
    certificate_alerts.extend(fallback_alerts)
    alerts_truncated = observed_alerts_truncated or fallback_alerts_truncated

    result: dict[str, Any] = {
        "total_certificates": len(unique_certs),
        "unique_fingerprints": len(seen_fingerprints),
        "self_signed": self_signed_count,
        "expired": expired_count,
        "not_yet_valid": not_yet_valid_count,
        "high_risk": high_risk_count,
        "certificates": cert_dicts,
        "zeek_ssl_summary": {
            "total": len(zeek_certs),
            "with_issues": sum(1 for c in zeek_certs if c.get("has_issues")),
            "entries": zeek_certs[:MAX_ZEEK_SSL_ENTRIES],
        },
        "alerts": {
            "self_signed_count": self_signed_count,
            "expired_count": expired_count,
            "high_risk_count": high_risk_count,
        },
        "certificate_alerts": certificate_alerts,
        "certificate_alerts_truncated": alerts_truncated,
        "timed_out": tls_timed_out,
        "tshark_scan_complete": bool(getattr(certificates, "scan_complete", False)),
    }

    if phase:
        alerts = result["alerts"]
        alert_msgs = []
        if alerts["self_signed_count"]:
            alert_msgs.append(f"{alerts['self_signed_count']} self-signed")
        if alerts["expired_count"]:
            alert_msgs.append(f"{alerts['expired_count']} expired")
        if alerts["high_risk_count"]:
            alert_msgs.append(f"{alerts['high_risk_count']} high-risk")

        summary = f"Found {len(unique_certs)} certificates"
        if zeek_certs:
            summary += f", {len(zeek_certs)} SSL connections"
        if alert_msgs:
            summary += f". Alerts: {', '.join(alert_msgs)}"
        if alerts_truncated:
            summary += f" (limited to {MAX_CERTIFICATE_ALERTS} certificate findings)"
        if tls_timed_out:
            summary += " (timed out, partial results)"
        phase.done(summary)

    return result


def _observed_certificate_alerts(
    certificates: list[Certificate],
    zeek_entries: list[dict[str, Any]],
    seen: set[tuple[str, str]],
) -> tuple[list[dict[str, Any]], bool]:
    """Keep qualifying service observations for each admitted TLS finding."""
    from app.contracts.findings import EvidenceRef
    from app.services.lineage import cap_observation_evidence, evidence_for_certificate_server, index_ssl_sessions

    grouped: dict[tuple[str, str, int, str], tuple[dict[str, Any], list[Certificate]]] = {}
    truncated = False
    for cert in certificates:
        if cert.cert_role != "server" or not cert.dst_ip:
            continue
        alerts = _certificate_alerts_for(
            {
                "fingerprint_sha256": cert.fingerprint_sha256,
                "subject_cn": cert.subject_cn,
                "server_name": cert.server_name,
                "server_ip": cert.dst_ip,
                "server_port": cert.dst_port,
                "observed_at": cert.observed_at.isoformat() if cert.observed_at else None,
                "is_self_signed": cert.is_self_signed,
                "is_expired": cert.is_expired,
                "is_not_yet_valid": cert.is_not_yet_valid,
            }
        )
        for alert in alerts:
            # The registry merges generated alerts by type and IP. These alerts carry no subject key.
            finding_key = alert["type"], cert.dst_ip
            if finding_key not in seen and len(seen) == MAX_CERTIFICATE_ALERTS:
                truncated = True
                continue
            seen.add(finding_key)
            key = cert.fingerprint_sha256, cert.dst_ip, cert.dst_port, alert["type"]
            alert["source"] = cert.source
            grouped.setdefault(key, (alert, []))[1].append(cert)

    ssl_sessions = index_ssl_sessions(zeek_entries)

    def observation_ref(cert: Certificate) -> dict[str, Any] | None:
        epoch = cert.observed_at.timestamp() if cert.observed_at else None
        if cert.source == "zeek":
            return EvidenceRef(
                source="zeek.ssl",
                uid=cert.zeek_uid,
                frames=[cert.frame_number] if cert.frame_number else [],
                t0=epoch,
                t1=epoch,
                src=cert.src_ip,
                dst=cert.dst_ip,
            ).to_dict()
        return evidence_for_certificate_server(
            server=cert.dst_ip,
            port=cert.dst_port,
            client=cert.src_ip,
            client_port=cert.src_port,
            frame=cert.frame_number,
            epoch=epoch,
            sessions=ssl_sessions,
        )

    results = []
    for alert, observations in grouped.values():
        refs = (ref for cert in observations if (ref := observation_ref(cert)) is not None)
        alert.update(cap_observation_evidence(refs))
        results.append(alert)
    return results, truncated
