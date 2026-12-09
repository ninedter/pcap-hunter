"""Old TLS and carve passes match the single fused tshark read."""

from __future__ import annotations

import shutil
import struct
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import UTC
from errno import EIO, EPERM
from pathlib import Path
from unittest.mock import patch

import pytest

from app.pipeline.carve import carve_http_payloads, read_carved
from app.pipeline.tls_certs import (
    TSHARK_CERT_FIELDS,
    analyze_certificates,
    certificate_from_tshark_line,
    extract_certificates_tshark,
)
from app.pipeline.tshark_fused import FUSED_FIELDS, FusedSession, fused_tshark_command
from scripts.make_bench_capture import _tcp_session, write_capture

pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is not installed")

_MANIFEST_KEYS = ("time", "tcp_stream", "content_type", "content_length", "sha256", "src_ip", "dst_ip")


def _manifest(items: list[dict]) -> list[dict]:
    return [{key: item.get(key, "") for key in _MANIFEST_KEYS} for item in items]


def test_fused_command_reads_the_capture_once_and_keeps_the_launcher():
    command = fused_tshark_command("/usr/bin/tshark", "capture.pcap")
    assert command[0] == "/usr/bin/tshark"
    assert command[1] == "-n"
    joined = " ".join(command)
    assert "tls.handshake.certificate" in joined
    assert "http.file_data" in joined
    assert "-E" in command and "separator=|" in command
    assert "quote=d" in command and "occurrence=a" in command
    assert FUSED_FIELDS[: len(TSHARK_CERT_FIELDS)] == TSHARK_CERT_FIELDS
    assert FUSED_FIELDS[-1] == "http.file_data"


def test_fused_line_demux_matches_the_legacy_parsers(tmp_path, monkeypatch):
    """One quoted fused line feeds the existing certificate and carve parsers."""
    from datetime import datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fused.example")])
    now = datetime.now(UTC)
    der = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    values = {
        "frame.number": "7",
        "ip.src": "198.51.100.8",
        "ip.dst": "10.1.0.5",
        "tcp.dstport": "51515",
        "tcp.srcport": "443",
        "tls.handshake.certificate": der.hex(),
        "tls.handshake.extensions_server_name": "fused.example",
        "frame.time_epoch": "1700000000.050000000",
        "tcp.stream": "4",
        "http.content_type": "text/plain",
        "http.content_length": "5",
        "http.file_data": "68656c6c6f",
        "ipv6.src": "",
        "ipv6.dst": "",
    }
    parts = []
    for field in FUSED_FIELDS:
        raw = values.get(field, "")
        parts.append(f'"{raw}"' if raw else "")
    fused_line = "|".join(parts)

    cert = certificate_from_tshark_line(fused_line)
    assert cert is not None
    assert cert.fingerprint_sha256 == __import__("hashlib").sha256(der).hexdigest()
    assert cert.dst_ip == "198.51.100.8"
    assert cert.dst_port == 443
    assert cert.server_name == "fused.example"
    assert cert.chain_length == 1

    from tests.test_carve_streaming import FakePopen

    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: FakePopen([fused_line + "\n"]))
    session = FusedSession("capture.pcap", str(tmp_path))
    session.run_once()
    assert session.certificates == [cert]
    assert len(session.carved) == 1
    assert session.carved[0]["sha256"] == __import__("hashlib").sha256(b"hello").hexdigest()
    assert session.carved[0]["src_ip"] == "198.51.100.8"
    assert session.carved[0]["time"] == "1700000000.050000000"


def test_fused_pass_matches_separate_tls_alerts_and_carve_manifest(tmp_path):
    """The parity gate: one read, same alert records and carved-file manifest."""
    capture = tmp_path / "bench.pcap"
    write_capture(capture, size_bytes=1024 * 1024, seed=20261130)
    separate_dir = tmp_path / "separate"
    fused_dir = tmp_path / "fused"
    separate_dir.mkdir()
    fused_dir.mkdir()

    separate_tls = analyze_certificates(pcap_path=capture)
    separate_carve = carve_http_payloads(str(capture), str(separate_dir))
    assert separate_tls["certificate_alerts"], "fixture capture should produce TLS alerts"
    assert separate_carve, "fixture capture should carve HTTP bodies"

    session = FusedSession(str(capture), str(fused_dir))
    session.run_once()
    fused_tls = analyze_certificates(pcap_path=capture, extracted=session.certificates)

    assert fused_tls == separate_tls
    assert _manifest(list(session.carved)) == _manifest(list(separate_carve))
    for new, old in zip(session.carved, separate_carve, strict=True):
        assert Path(new["path"]).read_bytes() == Path(old["path"]).read_bytes()
    assert "tls.handshake.certificate" in session.command
    assert "http.file_data" in session.command
    assert session.command.count("-r") == 1


def test_zeek_first_exact_fields_reproduce_fixture_tls_records(tmp_path):
    import pandas as pd

    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    extracted = extract_certificates_tshark(capture)
    assert len(extracted) == 12
    ssl_rows = []
    x509_by_fingerprint = {}
    for cert in reversed(extracted):
        ssl_rows.append(
            {
                "frame.number": cert.frame_number,
                "frame.time_epoch": cert.observed_at.timestamp(),
                "fingerprint_sha256": cert.fingerprint_sha256,
                "server_name": cert.server_name,
                "id.orig_h": cert.src_ip,
                "id.resp_h": cert.dst_ip,
                "id.resp_p": cert.dst_port,
                "cert_role": cert.cert_role,
                "chain_length": cert.chain_length,
            }
        )
        x509_by_fingerprint[cert.fingerprint_sha256] = {
            "fingerprint": cert.fingerprint_sha256,
            "fingerprint_sha1": cert.fingerprint_sha1,
            "certificate.subject": f"CN={cert.subject_cn},O={cert.subject_o}",
            "certificate.issuer": f"CN={cert.issuer_cn},O={cert.issuer_o}",
            "certificate.serial": cert.serial,
            "certificate.not_valid_before": cert.not_before.timestamp(),
            "certificate.not_valid_after": cert.not_after.timestamp(),
            "certificate.key_type": cert.key_type.lower(),
            "certificate.key_length": cert.key_bits,
            "certificate.sig_alg": cert.signature_algorithm,
            "san.dns": cert.sans,
        }
    tables = {"ssl.log": pd.DataFrame(ssl_rows), "x509.log": pd.DataFrame(x509_by_fingerprint.values())}
    expected = analyze_certificates(pcap_path=capture, zeek_tables=tables, extracted=extracted)
    assert expected["certificate_alerts"]
    with patch("app.pipeline.tls_certs.extract_certificates_tshark", side_effect=AssertionError("unexpected read")):
        actual = analyze_certificates(pcap_path=capture, zeek_tables=tables)
    expected_by_ip = {cert.dst_ip: cert for cert in extracted}
    for actual_alert, expected_alert in zip(actual["certificate_alerts"], expected["certificate_alerts"], strict=True):
        assert actual_alert.pop("source") == "zeek"
        assert expected_alert.pop("source") == "tshark"
        evidence = actual_alert.pop("evidence")[0]
        expected_alert.pop("evidence")
        cert = expected_by_ip[actual_alert["dst_ip"]]
        assert evidence["source"] == "zeek.ssl"
        assert evidence["frames"] == [cert.frame_number]
        assert evidence["t0"] == cert.observed_at.timestamp()
        expected_alert.update(
            dst_port=cert.dst_port, server_name=cert.server_name, timestamp=cert.observed_at.isoformat()
        )
    assert actual.pop("tshark_scan_complete") is False
    assert expected.pop("tshark_scan_complete") is True
    assert actual == expected


def test_fused_carve_preserves_multiple_http_occurrences(tmp_path):
    """Two HTTP responses in one frame retain their separate payloads and aligned lengths."""
    request = b"GET /one HTTP/1.1\r\nHost: bench.example\r\n\r\nGET /two HTTP/1.1\r\nHost: bench.example\r\n\r\n"
    response = (
        b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream; name="one,two|three"\r\n'
        b"Content-Length: 3\r\n\r\nfoo"
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; name=x\\y\r\nContent-Length: 3\r\n\r\nbar"
    )
    packets = []
    _tcp_session(packets, 0, "192.0.2.1", 42000, 80, [(True, request), (False, response)])
    capture = tmp_path / "pipelined.pcap"
    with capture.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for offset, packet in sorted(packets):
            output.write(struct.pack("<IIII", 1700000000, round(offset * 1_000_000), len(packet), len(packet)))
            output.write(packet)

    separate = carve_http_payloads(str(capture), str(tmp_path / "separate"))
    assert [row["content_length"] for row in separate] == ["3", "3"]
    assert [row["content_type"] for row in separate] == ["", ""]  # Parameter contains an ambiguous comma.
    assert [read_carved(row["path"]) for row in separate] == [b"foo", b"bar"]

    session = FusedSession(str(capture), str(tmp_path / "fused"))
    session.run_once()
    assert _manifest(session.carved) == _manifest(separate)
    assert [read_carved(row["path"]) for row in session.carved] == [b"foo", b"bar"]


@pytest.mark.parametrize("cutoff", ["carve-timeout", "job-deadline", "tls-timeout"])
def test_fused_cutoff_marks_only_the_truncated_stage(tmp_path, monkeypatch, cutoff):
    from app import config as C
    from app.pipeline.progress import WARNING_JOB_DEADLINE, CallbackProgress, JobDeadline
    from app.pipeline.runner import WARNING_CARVE_TIMEOUT, WARNING_TLS_CERTS_TIMEOUT
    from app.pipeline.tshark_fused import time
    from tests.test_carve_streaming import FakePopen

    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    output = subprocess.check_output(fused_tshark_command(shutil.which("tshark"), str(capture)), text=True)
    lines = output.splitlines(keepends=True)
    certificate = next(line for line in lines if line.rstrip().endswith("|"))
    bodies = [line for line in lines if not line.rstrip().endswith("|")]
    assert len(bodies) > 1
    now = 100.0

    tls_cutoff = cutoff == "tls-timeout"

    def reached_cutoff():
        nonlocal now
        yield bodies[0]
        if tls_cutoff:
            yield certificate
        now += 2
        yield certificate
        yield bodies[1]

    monkeypatch.setattr(time, "monotonic", lambda: now)
    monkeypatch.setattr(C, "CARVE_DIR", tmp_path / "carved")
    monkeypatch.setattr(C, "CARVE_TIMEOUT_SECONDS", 1 if cutoff == "carve-timeout" else 20)
    monkeypatch.setattr(C, "TLS_EXTRACT_TIMEOUT_SECONDS", 1 if tls_cutoff else 30)
    process = FakePopen(reached_cutoff())
    deadline = JobDeadline.after(1) if cutoff == "job-deadline" else None
    progress = CallbackProgress(lambda _event: None)
    with patch("subprocess.Popen", return_value=process):
        result = _run_with_uncovered_zeek(capture, tmp_path, monkeypatch, progress, deadline=deadline)

    stages = result.capture_metrics["perf"]["stages"]
    assert len(result.carved_items) == (2 if tls_cutoff else 1)
    warnings = {
        "tls-timeout": WARNING_TLS_CERTS_TIMEOUT,
        "carve-timeout": WARNING_CARVE_TIMEOUT,
        "job-deadline": WARNING_JOB_DEADLINE,
    }
    assert set(warnings.values()).intersection(result.warnings) == {warnings[cutoff]}
    assert stages["carve"]["partial"] is not tls_cutoff
    assert stages["carve"]["bytes_read"] == (capture.stat().st_size if tls_cutoff else None)
    assert stages["carve"]["bytes_written"] == sum(Path(item["path"]).stat().st_size for item in result.carved_items)
    assert result.tls_analysis["total_certificates"] == 1
    assert stages["tls_certs"]["partial"] is tls_cutoff
    assert stages["tls_certs"]["bytes_read"] == (None if tls_cutoff else capture.stat().st_size)


def test_fused_carve_cap_keeps_tls_coverage(tmp_path, monkeypatch):
    from app import config as C
    from app.pipeline.carve import WARNING_CARVE_TRUNCATED

    monkeypatch.setattr(C, "CARVE_MAX_FILES", 2)
    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    warnings = []
    separate = carve_http_payloads(str(capture), str(tmp_path / "separate"), warnings=warnings)
    session = FusedSession(str(capture), str(tmp_path / "fused"))
    session.run_once()

    assert _manifest(session.carved) == _manifest(separate)
    assert session.warnings == warnings == [WARNING_CARVE_TRUNCATED]
    assert len(session.certificates) == 12
    assert session.certificates.scan_complete
    assert not session.carved.scan_complete


def test_fused_watchdog_drains_complete_rows_and_drops_partial_tail(tmp_path, monkeypatch):
    from app import config as C

    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    output = subprocess.check_output(fused_tshark_command(shutil.which("tshark"), str(capture)), text=True)
    lines = output.splitlines(keepends=True)
    certificate = next(line for line in lines if line.rstrip().endswith("|"))
    bodies = [line for line in lines if not line.rstrip().endswith("|")]
    separate = carve_http_payloads(str(capture), str(tmp_path / "separate"))
    payload = bodies[0] + bodies[1] + certificate + bodies[2].rstrip("\n")
    script = (
        f"import sys, time; sys.stdout.write({payload!r}); sys.stdout.flush(); "
        "print('ready', file=sys.stderr, flush=True); time.sleep(10)"
    )
    killed = threading.Event()
    real_popen = subprocess.Popen
    real_timer = threading.Timer

    def child(_argv, **kwargs):
        proc = real_popen([sys.executable, "-c", script], **kwargs)
        assert proc.stderr.readline() == "ready\n"
        return proc

    def timer(interval, callback):
        def fire():
            callback()
            killed.set()

        return real_timer(interval, fire)

    class PausedCarve:
        def should_skip(self):
            return False

        def set(self, _percent, message):
            if message == "Carved 1":
                assert killed.wait(5)

    monkeypatch.setattr(C, "CARVE_TIMEOUT_SECONDS", 0.25)
    monkeypatch.setattr(C, "TLS_EXTRACT_TIMEOUT_SECONDS", 0.25)
    session = FusedSession(str(capture), str(tmp_path / "fused"), carve_phase=PausedCarve())
    with patch("subprocess.Popen", side_effect=child), patch("threading.Timer", side_effect=timer):
        session.run_once()

    assert killed.is_set()
    assert session.certificates.timed_out and session.carved.timed_out
    assert not session.certificates.scan_complete and not session.carved.scan_complete
    assert [cert.frame_number for cert in session.certificates] == [
        certificate_from_tshark_line(certificate).frame_number
    ]
    assert len(session.carved) == len(list((tmp_path / "fused").glob("*.carved.gz"))) == 2
    assert _manifest(session.carved) == _manifest(separate[:2])


@pytest.mark.skipif(sys.platform == "win32", reason="requires a POSIX process group")
def test_fused_watchdog_closes_pipes_inherited_by_parser_descendant(tmp_path, monkeypatch):
    from app import config as C

    helper = "import sys, time; print('ready', file=sys.stderr, flush=True); time.sleep(4)"
    wrapper = f"import subprocess, sys; subprocess.Popen([sys.executable, '-c', {helper!r}])"
    real_popen = subprocess.Popen
    children = []

    def child(_argv, **kwargs):
        proc = real_popen([sys.executable, "-c", wrapper], **kwargs)
        children.append(proc)
        assert proc.stderr.readline() == "ready\n"
        assert proc.wait(timeout=2) == 0
        return proc

    monkeypatch.setattr(C, "CARVE_TIMEOUT_SECONDS", 0.25)
    monkeypatch.setattr(C, "TLS_EXTRACT_TIMEOUT_SECONDS", 0.25)
    session = FusedSession("dummy.pcap", str(tmp_path / "fused"))
    with patch("subprocess.Popen", side_effect=child):
        start = time.monotonic()
        session.run_once()

    assert time.monotonic() - start < 3
    assert session.certificates.timed_out and session.carved.timed_out
    assert children[0].stdout.read() == children[0].stderr.read() == ""


@pytest.mark.skipif(sys.platform == "win32", reason="requires a POSIX process group and pipe selection")
def test_fused_early_exit_closes_stdout_from_descendant_of_exited_wrapper(tmp_path, monkeypatch):
    from select import select

    from app import config as C
    from tests.test_carve_streaming import FakePhase

    helper = "import time; print('first row', flush=True); time.sleep(4)"
    wrapper = f"import subprocess, sys; subprocess.Popen([sys.executable, '-c', {helper!r}], stderr=subprocess.DEVNULL)"
    real_popen = subprocess.Popen
    children = []

    def child(_argv, **kwargs):
        proc = real_popen([sys.executable, "-c", wrapper], **kwargs)
        assert proc.wait(timeout=2) == 0
        proc.stderr.close()
        proc.stderr = None
        children.append(proc)
        return proc

    monkeypatch.setattr(C, "TLS_EXTRACT_TIMEOUT_SECONDS", 0)
    monkeypatch.setattr(C, "CARVE_TIMEOUT_SECONDS", 3)
    session = FusedSession("dummy.pcap", str(tmp_path / "fused"), carve_phase=FakePhase(skip_after=2))
    with patch("subprocess.Popen", side_effect=child):
        session.run_once()

    with children[0].stdout as stdout:
        assert select([stdout], [], [], 2)[0]
        assert stdout.read() == ""
    assert session.certificates.timed_out and not session.carved.timed_out


def _run_with_uncovered_zeek(capture, tmp_path, monkeypatch, progress, *, deadline=None):
    import app.pipeline.runner as R
    from tests.test_zeek_first_tls import _stock_ssl

    ssl_log = tmp_path / "ssl.log"
    _stock_ssl().to_json(ssl_log, orient="records", lines=True)
    monkeypatch.setattr(R.C, "ZEEK_DIR", tmp_path / "zeek")
    monkeypatch.setattr(R, "run_zeek", lambda _path, _out, phase=None: {"ssl.log": str(ssl_log)})
    monkeypatch.setattr(R, "analyze_dns", lambda *_args, **_kwargs: {})
    return R.run_pipeline(
        str(capture),
        "review-fixture",
        R.PipelineOptions(
            osint_enabled=False, llm_enabled=False, do_pyshark=False, do_yara=False, pre_count=False, deadline=deadline
        ),
        progress,
    )


def test_runner_keeps_tls_when_carve_output_directory_is_unavailable(tmp_path, monkeypatch):
    from app import config as C
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import WARNING_CARVE_FAILED, WARNING_TLS_CERTS_FAILED

    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    unavailable = tmp_path / "carved"
    unavailable.touch()
    monkeypatch.setattr(C, "CARVE_DIR", unavailable)
    result = _run_with_uncovered_zeek(capture, tmp_path, monkeypatch, CallbackProgress(lambda _event: None))

    assert WARNING_CARVE_FAILED in result.warnings
    assert WARNING_TLS_CERTS_FAILED not in result.warnings
    assert result.tls_analysis["total_certificates"] == 1
    assert result.tls_analysis["certificate_alerts"]
    assert result.carved_items == []


@pytest.mark.parametrize("skip_after", [0, 1, None], ids=["pre-skipped", "skipped-at-launch", "skipped-during-setup"])
def test_runner_skipped_tls_uses_carve_filter_and_timeout(tmp_path, monkeypatch, skip_after):
    from app import config as C
    from app.pipeline.runner import WARNING_CARVE_TIMEOUT, WARNING_TLS_CERTS_TIMEOUT
    from tests.test_carve_streaming import FakePhase

    skip_during_setup = threading.Event()
    carve_root = tmp_path / "carved"
    real_mkdir = Path.mkdir

    def mkdir(path, *args, **kwargs):
        result = real_mkdir(path, *args, **kwargs)
        if path.parent == carve_root:
            skip_during_setup.set()
        return result

    class SkipTLSPhase(FakePhase):
        def should_skip(self):
            return skip_during_setup.is_set() or super().should_skip()

    class SkipTLS:
        def start_phase(self, title):
            return SkipTLSPhase(skip_after=skip_after) if title == "TLS Certificate Analysis" else FakePhase()

    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    monkeypatch.setattr(C, "CARVE_DIR", carve_root)
    if skip_after is None:
        monkeypatch.setattr(Path, "mkdir", mkdir)
    monkeypatch.setattr(C, "CARVE_TIMEOUT_SECONDS", 0.25)
    monkeypatch.setattr(C, "TLS_EXTRACT_TIMEOUT_SECONDS", 3)
    real_popen = subprocess.Popen
    commands = []

    def silent_child(argv, **kwargs):
        commands.append(argv)
        return real_popen([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)

    with patch("subprocess.Popen", side_effect=silent_child):
        start = time.monotonic()
        result = _run_with_uncovered_zeek(capture, tmp_path, monkeypatch, SkipTLS())

    assert result.tls_analysis == {"skipped": True}
    assert WARNING_CARVE_TIMEOUT in result.warnings
    assert WARNING_TLS_CERTS_TIMEOUT not in result.warnings
    assert len(commands) == 1 and "tls.handshake.certificate" not in commands[0]
    assert "http && http.file_data" in commands[0]
    assert time.monotonic() - start < 2


def test_runner_keeps_later_tls_rows_after_carve_cleanup_io_error(tmp_path, monkeypatch):
    from app import config as C
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import WARNING_CARVE_FAILED, WARNING_TLS_CERTS_FAILED

    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    expected_tls = analyze_certificates(pcap_path=capture)
    raw = subprocess.check_output(fused_tshark_command(shutil.which("tshark"), str(capture)), text=True)
    first_bodies = [line for line in raw.splitlines(keepends=True) if not line.rstrip().endswith("|")][:2]
    cert_rows = [line for line in raw.splitlines(keepends=True) if line.rstrip().endswith("|")]
    payload = "".join(first_bodies + cert_rows)
    script = f"import sys; sys.stdout.write({payload!r})"
    real_unlink = Path.unlink
    real_popen = subprocess.Popen
    cleanup_errors = []
    launched = []

    def unlink(path, *args, **kwargs):
        if path.name.startswith(".carve-"):
            cleanup_errors.append(path)
            raise OSError(EIO, "test carve cleanup failure")
        return real_unlink(path, *args, **kwargs)

    def child(argv, **kwargs):
        launched.append(argv)
        return real_popen([sys.executable, "-c", script], **kwargs)

    monkeypatch.setattr(C, "CARVE_DIR", tmp_path / "carved")
    monkeypatch.setattr(Path, "unlink", unlink)
    with patch("subprocess.Popen", side_effect=child):
        result = _run_with_uncovered_zeek(capture, tmp_path, monkeypatch, CallbackProgress(lambda _event: None))

    assert len(launched) == 1 and "tls.handshake.certificate" in launched[0] and "http.file_data" in launched[0]
    assert len(cleanup_errors) == 1
    assert WARNING_CARVE_FAILED in result.warnings
    assert WARNING_TLS_CERTS_FAILED not in result.warnings
    assert result.tls_analysis["certificates"] == expected_tls["certificates"]
    assert result.tls_analysis["certificate_alerts"] == expected_tls["certificate_alerts"]
    assert result.carved_items == []


@pytest.mark.skipif(sys.platform == "win32", reason="requires a POSIX process group")
@pytest.mark.parametrize("exit_race", [False, True], ids=["already-exited", "exits-at-kill"])
def test_fused_watchdog_reaps_naturally_exited_parser(tmp_path, monkeypatch, exit_race):
    import os

    from app import config as C

    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    raw = subprocess.check_output(fused_tshark_command(shutil.which("tshark"), str(capture)), text=True)
    rows = raw.splitlines(keepends=True)
    body = next(row for row in rows if not row.rstrip().endswith("|"))
    cert_row = next(row for row in rows if row.rstrip().endswith("|"))
    script = f"import sys; sys.stdout.write({(body + cert_row)!r})"
    done = threading.Event()
    watchdog_errors = []
    polls = []
    real_timer = threading.Timer
    real_popen = subprocess.Popen
    real_killpg = os.killpg
    process = None

    def child(_argv, **kwargs):
        nonlocal process
        process = real_popen([sys.executable, "-c", script], **kwargs)
        # Synchronize on child shutdown without reaping it. This keeps host
        # load from turning the reap race into a parser startup timeout.
        assert process.stderr.read() == ""
        poll = process.poll

        def poll_at_exit():
            polls.append(True)
            return None if exit_race and len(polls) == 1 else poll()

        process.poll = poll_at_exit
        return process

    def killpg(group, sig):
        if process.returncode is None:
            raise PermissionError(EPERM, "macOS process group with an unreaped leader")
        return real_killpg(group, sig)

    def timer(interval, callback):
        def fire():
            try:
                callback()
            except OSError as exc:
                watchdog_errors.append(exc)
            finally:
                done.set()

        return real_timer(interval, fire)

    class PauseCarve:
        def should_skip(self):
            return False

        def set(self, _percent, message):
            if message == "Carved 1":
                assert done.wait(5)

    monkeypatch.setattr(C, "CARVE_TIMEOUT_SECONDS", 0.4)
    monkeypatch.setattr(C, "TLS_EXTRACT_TIMEOUT_SECONDS", 0.4)
    monkeypatch.setattr(os, "killpg", killpg)
    session = FusedSession(str(capture), str(tmp_path / "fused"), carve_phase=PauseCarve())
    with patch("subprocess.Popen", side_effect=child), patch("threading.Timer", side_effect=timer):
        session.run_once()

    assert done.is_set()
    assert watchdog_errors == []
    assert process.returncode == 0
    assert len(session.carved) == len(session.certificates) == 1


def test_runner_fused_session_launches_one_tshark(tmp_path, monkeypatch):
    """Both stages share the capture read when Zeek cannot cover TLS."""
    from app import config as C
    from app.pipeline.perf import PerfCollector
    from app.pipeline.progress import CallbackProgress

    capture = tmp_path / "bench.pcap"
    write_capture(capture, size_bytes=1024 * 1024, seed=20261130)
    monkeypatch.setattr(C, "CARVE_DIR", tmp_path / "carved")

    launched: list[list[str]] = []
    launch_samples = []
    started_samples = set()
    parser_launch = threading.Event()
    real_popen = subprocess.Popen
    real_stage = PerfCollector.stage

    @contextmanager
    def stage(collector, name, **kwargs):
        if name == "carve":
            # Let the TLS worker try to launch before the carve worker enters its timer.
            parser_launch.wait(0.25)
        with real_stage(collector, name, **kwargs) as sample:
            started_samples.add(name)
            yield sample

    def counting_popen(cmd, **kwargs):
        launched.append(list(cmd))
        launch_samples.append(started_samples.copy())
        parser_launch.set()
        return real_popen(cmd, **kwargs)

    monkeypatch.setattr(PerfCollector, "stage", stage)
    with patch("subprocess.Popen", side_effect=counting_popen):
        result = _run_with_uncovered_zeek(capture, tmp_path, monkeypatch, CallbackProgress(lambda _event: None))

    tshark_reads = [cmd for cmd in launched if _has_tshark(cmd) and "-r" in cmd]
    assert len(tshark_reads) == 1, tshark_reads
    assert {"tls_certs", "carve"} <= launch_samples[0]
    assert result.tls_analysis["certificate_alerts"]
    assert result.carved_items
    perf = result.capture_metrics["perf"]
    assert "post_parse" in perf["parallel_groups"]
    for name in ("tls_certs", "carve"):
        assert perf["stages"][name]["wall_seconds"] > 0
        assert perf["stages"][name]["bytes_read"] == capture.stat().st_size
        assert perf["stages"][name]["partial"] is False


def _has_tshark(cmd: list[str]) -> bool:
    return any(Path(part).name == "tshark" for part in cmd)


def test_runner_keeps_a_separate_carve_when_zeek_covers_tls(tmp_path, monkeypatch):
    """Covered Zeek logs skip the deep read, so carve must not ride a fused tshark."""
    import app.pipeline.runner as R
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline
    from tests.test_zeek_first_tls import _covered_tables

    covered = _covered_tables()
    capture = tmp_path / "bench.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    logs = {}
    for name, frame in covered.items():
        path = tmp_path / name
        frame.to_json(path, orient="records", lines=True)
        logs[name] = str(path)
    monkeypatch.setattr(R.C, "ZEEK_DIR", tmp_path / "zeek")
    monkeypatch.setattr(R.C, "CARVE_DIR", tmp_path / "carved")
    monkeypatch.setattr(R, "run_zeek", lambda _path, _out, phase=None: logs)
    monkeypatch.setattr(R, "analyze_dns", lambda *_args, **_kwargs: {})

    launched: list[list[str]] = []
    real_popen = __import__("subprocess").Popen

    def counting_popen(cmd, **kwargs):
        launched.append(list(cmd))
        return real_popen(cmd, **kwargs)

    with patch("subprocess.Popen", side_effect=counting_popen):
        result = run_pipeline(
            str(capture),
            "zeek-covered",
            PipelineOptions(
                osint_enabled=False,
                llm_enabled=False,
                do_pyshark=False,
                do_zeek=True,
                do_carve=True,
                do_yara=False,
                pre_count=False,
            ),
            CallbackProgress(lambda _event: None),
        )

    tshark_reads = [cmd for cmd in launched if _has_tshark(cmd) and "-r" in cmd]
    assert len(tshark_reads) == 1, tshark_reads
    assert "http.file_data" in tshark_reads[0]
    assert "tls.handshake.certificate" not in tshark_reads[0]
    assert result.tls_analysis["certificate_alerts"][0]["dst_ip"] == "203.0.113.9"
    assert result.tls_analysis["certificate_alerts"][0]["source"] == "zeek"
    assert result.carved_items
    stages = result.capture_metrics["perf"]["stages"]
    assert stages["tls_certs"]["bytes_read"] is None
    assert stages["carve"]["bytes_read"] == capture.stat().st_size
