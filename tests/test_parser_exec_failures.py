"""A real launcher must preserve parser failure paths after Popen succeeds."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.fixture(params=["missing", "not_executable"])
def unavailable_parser(tmp_path, request):
    target = tmp_path / "unavailable-parser"
    if request.param == "not_executable":
        target.write_text("not an executable", encoding="utf-8")
        target.chmod(0o644)
    return target


def test_carve_reports_real_launcher_exec_failure(monkeypatch, tmp_path, unavailable_parser):
    from app.pipeline.carve import CarveError, carve_http_payloads

    monkeypatch.setattr("app.utils.common.find_bin", lambda *args, **kwargs: str(unavailable_parser))

    with pytest.raises(CarveError, match="tshark exec failed"):
        carve_http_payloads(str(tmp_path / "capture.pcap"), str(tmp_path / "carved"))


def test_real_launcher_carve_failure_reaches_runner_warning(monkeypatch, tmp_path, unavailable_parser):
    import pandas as pd

    from app import config as C
    from app.pipeline import runner as R
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import WARNING_CARVE_FAILED, PipelineOptions, run_pipeline

    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes((Path(__file__).parent / "fixtures" / "tiny.pcap").read_bytes())
    monkeypatch.setattr(C, "ZEEK_DIR", tmp_path / "zeek")
    monkeypatch.setattr(C, "CARVE_DIR", tmp_path / "carved")
    monkeypatch.setattr(R, "run_zeek", lambda p, d, phase=None: {"dns.log": str(tmp_path / "dns.log")})
    monkeypatch.setattr(R, "load_zeek_any", lambda p, max_rows=None: pd.DataFrame({"query": ["a.example"]}))
    monkeypatch.setattr(R, "analyze_dns", lambda *args, **kwargs: {})
    monkeypatch.setattr(R, "analyze_certificates", lambda *args, **kwargs: {})
    monkeypatch.setattr("app.utils.common.find_bin", lambda *args, **kwargs: str(unavailable_parser))

    result = run_pipeline(
        pcap_path=str(pcap),
        case_id="missing-parser",
        options=PipelineOptions(
            osint_enabled=False,
            llm_enabled=False,
            do_pyshark=False,
            do_zeek=True,
            do_carve=True,
            do_yara=False,
            pre_count=False,
        ),
        progress=CallbackProgress(callback=lambda _event: None, total_phases=0),
    )

    assert WARNING_CARVE_FAILED in result.warnings


def test_pyshark_reports_real_launcher_exec_failure(monkeypatch, tmp_path, unavailable_parser):
    from app.pipeline import pyshark_pass

    class Phase:
        done_message = None

        def should_skip(self):
            return False

        def done(self, message):
            self.done_message = message

    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"capture")
    phase = Phase()
    monkeypatch.setattr(pyshark_pass, "find_bin", lambda *args, **kwargs: str(unavailable_parser))

    result = pyshark_pass.parse_pcap_pyshark(str(pcap), limit_packets=None, phase=phase, total_packets=None)

    assert result["flows"] == []
    assert result["parse_stats"]["error"] == "tshark exec failed (rc=127)"
    assert phase.done_message == "Tshark parsing failed."


def test_tls_reports_real_launcher_exec_failure(monkeypatch, tmp_path, unavailable_parser, caplog):
    from app.pipeline import tls_certs

    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"capture")
    monkeypatch.setattr(tls_certs, "find_bin", lambda *args, **kwargs: str(unavailable_parser))

    with caplog.at_level("WARNING", logger=tls_certs.__name__):
        certificates = tls_certs.extract_certificates_tshark(pcap)

    assert certificates == []
    assert certificates.timed_out is False
    assert any("parser exec failed:" in record.getMessage() for record in caplog.records)


def test_zeek_reports_real_launcher_exec_failure(monkeypatch, tmp_path, unavailable_parser):
    from app.pipeline import zeek

    monkeypatch.setattr(zeek, "find_bin", lambda *args, **kwargs: str(unavailable_parser))

    with pytest.raises(subprocess.CalledProcessError) as failure:
        zeek.run_zeek(str(tmp_path / "capture.pcap"), str(tmp_path / "zeek"))

    assert failure.value.returncode == 127
    assert "parser exec failed:" in failure.value.stderr


def test_packet_count_reports_real_launcher_exec_failure(monkeypatch, tmp_path, unavailable_parser, caplog):
    from app.pipeline import pcap_count

    monkeypatch.setattr(pcap_count, "find_bin", lambda *args, **kwargs: str(unavailable_parser))

    with caplog.at_level("ERROR", logger="app.runtime"):
        count = pcap_count.count_packets_fast(str(tmp_path / "capture.pcap"))

    assert count is None
    assert sum("parser exec failed:" in record.getMessage() for record in caplog.records) == 2


def test_capture_reports_real_launcher_exec_failure(monkeypatch, tmp_path, unavailable_parser):
    from app.pipeline import capture

    monkeypatch.setattr(capture, "find_bin", lambda *args, **kwargs: str(unavailable_parser))
    monkeypatch.setattr(capture.LiveCapture, "_validate_interface", staticmethod(lambda interface: None))

    assert capture.list_interfaces() == []
    with pytest.raises(RuntimeError, match="parser exec failed:"):
        capture.LiveCapture("test-interface", str(tmp_path / "live.pcap")).start()


@pytest.mark.skipif(os.name != "posix", reason="POSIX exec replaces the launcher process")
def test_capture_reports_exec_failure_after_slow_launcher_start(monkeypatch, tmp_path):
    from app.pipeline import capture

    target = tmp_path / "non-executable-tshark"
    target.write_text("not an executable", encoding="utf-8")
    target.chmod(0o644)
    monkeypatch.setattr(capture, "find_bin", lambda *args, **kwargs: str(target))
    monkeypatch.setattr(capture.LiveCapture, "_validate_interface", staticmethod(lambda interface: None))
    real_parser_command = capture.parser_command

    def delayed_launcher(command, **kwargs):
        argv, env = real_parser_command(command, **kwargs)
        delay = "import os, sys, time; time.sleep(1); os.execv(sys.argv[1], sys.argv[1:])"
        return [sys.executable, "-I", "-c", delay, *argv], env

    monkeypatch.setattr(capture, "parser_command", delayed_launcher)
    live = capture.LiveCapture("test-interface", str(tmp_path / "live.pcap"))
    try:
        with pytest.raises(RuntimeError, match="parser exec failed:"):
            live.start()
    finally:
        live.stop()


@pytest.mark.skipif(os.name != "posix", reason="uses a POSIX shell")
def test_capture_starts_and_stops_real_launcher_child(monkeypatch, tmp_path):
    from app.pipeline import capture

    target = tmp_path / "tshark"
    target.write_text("#!/bin/sh\nexec /bin/sleep 30\n", encoding="utf-8")
    target.chmod(0o755)
    monkeypatch.setattr(capture, "find_bin", lambda *args, **kwargs: str(target))
    monkeypatch.setattr(capture.LiveCapture, "_validate_interface", staticmethod(lambda interface: None))

    live = capture.LiveCapture("test-interface", str(tmp_path / "live.pcap"))
    try:
        live.start()
        assert live.is_running()
        process = live.process
    finally:
        live.stop()

    assert process.poll() is not None
    assert not live.is_running()


def test_provenance_version_probe_handles_real_launcher_exec_failure(monkeypatch, tmp_path, unavailable_parser):
    from app.agents import provenance
    from app.database.models import Job

    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"capture")
    monkeypatch.setattr(provenance.shutil, "which", lambda name: str(unavailable_parser))

    result = provenance.capture_provenance(Job(id="job-1", pcap_path=str(pcap)), {"do_yara": False})

    assert result["tool_versions"]["tshark"] == "unavailable"
    assert result["tool_versions"]["zeek"] == "unavailable"


def test_openssl_fallback_handles_real_launcher_exec_failure(monkeypatch, tmp_path, unavailable_parser):
    from app.pipeline import tls_certs

    monkeypatch.setenv("PATH", str(tmp_path))
    if unavailable_parser.exists():
        openssl = tmp_path / "openssl"
        openssl.write_text("not an executable", encoding="utf-8")
        openssl.chmod(0o644)

    assert tls_certs._parse_cert_with_openssl_fallback(b"invalid certificate") == {}
