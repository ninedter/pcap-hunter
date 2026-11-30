"""Old TLS and carve passes match the single fused tshark read."""

from __future__ import annotations

import shutil
import struct
import subprocess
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
from app.pipeline.tshark_fused import FUSED_FIELDS, FusedSession, carve_tab_line, fused_tshark_command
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


def test_fused_line_demux_matches_the_legacy_parsers(tmp_path):
    """One quoted fused line feeds the existing certificate and carve parsers."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fused.example")])
    now = datetime.now(timezone.utc)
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

    tab = carve_tab_line(fused_line)
    assert tab is not None
    from app.pipeline.carve import CarveAccumulator

    acc = CarveAccumulator(str(tmp_path))
    acc.consume_line(tab + "\n")
    assert len(acc.results) == 1
    assert acc.results[0]["sha256"] == __import__("hashlib").sha256(b"hello").hexdigest()
    assert acc.results[0]["src_ip"] == "198.51.100.8"
    assert acc.results[0]["time"] == "1700000000.050000000"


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
        assert analyze_certificates(pcap_path=capture, zeek_tables=tables) == expected


def test_fused_carve_preserves_multiple_http_occurrences(tmp_path):
    """Keep TShark's comma-joined body and metadata for pipelined responses."""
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
    assert len(separate) == 1
    assert separate[0]["content_length"] == "3,3"
    assert read_carved(separate[0]["path"]) == b"666f6f,626172"

    session = FusedSession(str(capture), str(tmp_path / "fused"))
    session.run_once()
    assert _manifest(session.carved) == _manifest(separate)
    assert read_carved(session.carved[0]["path"]) == read_carved(separate[0]["path"])


def test_fused_deadline_keeps_complete_carves_and_later_certificates(tmp_path, monkeypatch):
    from app import config as C
    from app.pipeline.progress import WARNING_JOB_DEADLINE, DeadlinePhaseHandle, JobDeadline
    from app.pipeline.tshark_fused import time
    from tests.test_carve_streaming import FakePhase, FakePopen

    capture = tmp_path / "mixed.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    output = subprocess.check_output(fused_tshark_command(shutil.which("tshark"), str(capture)), text=True)
    lines = output.splitlines(keepends=True)
    certificate = next(line for line in lines if line.rstrip().endswith("|"))
    bodies = [line for line in lines if not line.rstrip().endswith("|")]
    assert len(bodies) > 1
    now = 100.0

    def reached_deadline():
        nonlocal now
        yield bodies[0]
        now += 2
        yield certificate
        yield bodies[1]

    monkeypatch.setattr(time, "monotonic", lambda: now)
    monkeypatch.setattr(C, "CARVE_TIMEOUT_SECONDS", 20)
    monkeypatch.setattr(C, "TLS_EXTRACT_TIMEOUT_SECONDS", 30)
    process = FakePopen(reached_deadline())
    deadline = JobDeadline.after(1)
    phase = DeadlinePhaseHandle(FakePhase(), deadline)
    session = FusedSession(str(capture), str(tmp_path / "fused"), deadline=deadline, carve_phase=phase)
    with patch("subprocess.Popen", return_value=process):
        session.run_once()

    assert len(session.carved) == 1
    assert session.warnings == [WARNING_JOB_DEADLINE]
    assert session.carved.deadline_hit and session.carved.timed_out
    assert len(session.certificates) == 1
    assert not session.certificates.timed_out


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


def test_runner_fused_session_launches_one_tshark(tmp_path, monkeypatch):
    """Both stages share the capture read when Zeek cannot cover TLS."""
    import pandas as pd

    import app.pipeline.runner as R
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline

    capture = tmp_path / "bench.pcap"
    write_capture(capture, size_bytes=1024 * 1024, seed=20261130)
    monkeypatch.setattr(R, "count_packets_fast", lambda _path: 10)
    monkeypatch.setattr(
        R,
        "parse_pcap_pyshark",
        lambda _path, **_kwargs: {
            "flows": [],
            "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": [], "macs": []},
        },
    )
    monkeypatch.setattr(R, "run_zeek", lambda _path, _out, phase=None: {"ssl.log": str(tmp_path / "ssl.log")})
    monkeypatch.setattr(R, "load_zeek_any", lambda _path, max_rows=None: pd.DataFrame({"server_name": ["a.example"]}))
    monkeypatch.setattr(R, "analyze_dns", lambda *_args, **_kwargs: {})

    launched: list[list[str]] = []
    real_popen = __import__("subprocess").Popen

    def counting_popen(cmd, **kwargs):
        launched.append(list(cmd))
        return real_popen(cmd, **kwargs)

    with patch("subprocess.Popen", side_effect=counting_popen):
        result = run_pipeline(
            str(capture),
            "fused-case",
            PipelineOptions(
                osint_enabled=False,
                llm_enabled=False,
                do_pyshark=True,
                do_zeek=True,
                do_carve=True,
                do_yara=False,
                pre_count=False,
            ),
            CallbackProgress(lambda _event: None),
        )

    tshark_reads = [cmd for cmd in launched if _has_tshark(cmd) and "-r" in cmd]
    assert len(tshark_reads) == 1, tshark_reads
    assert result.tls_analysis["certificate_alerts"]
    assert result.carved_items
    assert "tls_certs" in result.stages_run
    assert "carve" in result.stages_run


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
    monkeypatch.setattr(R, "run_zeek", lambda _path, _out, phase=None: {"ssl.log": "ssl.log", "x509.log": "x509.log"})
    monkeypatch.setattr(R, "load_zeek_any", lambda path, max_rows=None: covered[path])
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
    assert result.tls_analysis["certificate_alerts"][0]["source"] == "tshark"
    assert result.carved_items
