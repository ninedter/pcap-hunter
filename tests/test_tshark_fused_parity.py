"""Old TLS and carve passes match the single fused tshark read."""

from __future__ import annotations

import shutil
from pathlib import Path
from unittest.mock import patch

import pytest

from app.pipeline.carve import carve_http_payloads, read_carved
from app.pipeline.tls_certs import TSHARK_CERT_FIELDS, analyze_certificates, certificate_from_tshark_line
from app.pipeline.tshark_fused import FUSED_FIELDS, FusedSession, carve_tab_line, fused_tshark_command
from scripts.make_bench_capture import write_capture

pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is not installed")

_MANIFEST_KEYS = ("time", "tcp_stream", "content_type", "content_length", "sha256", "src_ip", "dst_ip")


def _manifest(items: list[dict]) -> list[dict]:
    return [{key: item.get(key, "") for key in _MANIFEST_KEYS} for item in items]


def _cert_record(cert: dict) -> dict:
    """Fields that decide alert records and the carved-file comparison's sibling."""
    return {
        key: cert.get(key)
        for key in (
            "subject_cn",
            "issuer_cn",
            "fingerprint_sha256",
            "fingerprint_sha1",
            "server_name",
            "dst_ip",
            "dst_port",
            "server_ip",
            "server_port",
            "client_ip",
            "is_self_signed",
            "is_expired",
            "is_not_yet_valid",
            "risk_score",
            "risk_reasons",
            "cert_role",
            "chain_length",
            "observed_at",
            "frame_number",
            "server_ips",
        )
    }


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

    assert fused_tls["alerts"] == separate_tls["alerts"]
    assert fused_tls["certificate_alerts"] == separate_tls["certificate_alerts"]
    assert [_cert_record(cert) for cert in fused_tls["certificates"]] == [
        _cert_record(cert) for cert in separate_tls["certificates"]
    ]
    assert _manifest(list(session.carved)) == _manifest(list(separate_carve))
    for new, old in zip(session.carved, separate_carve, strict=True):
        assert read_carved(new["path"]) == read_carved(old["path"])
    assert "tls.handshake.certificate" in session.command
    assert "http.file_data" in session.command
    assert session.command.count("-r") == 1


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
    import pandas as pd

    import app.pipeline.runner as R
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline
    from tests.test_zeek_first_tls import _covered_tables

    covered = _covered_tables()
    merged = pd.concat([covered["ssl.log"], covered["x509.log"]], axis=1)
    capture = tmp_path / "bench.pcap"
    write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    monkeypatch.setattr(R, "run_zeek", lambda _path, _out, phase=None: {"ssl.log": "ssl.log", "x509.log": "x509.log"})
    monkeypatch.setattr(R, "load_zeek_any", lambda _path, max_rows=None: merged)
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
