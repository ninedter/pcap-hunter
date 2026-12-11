"""Console commands keep headless analysis offline and return machine-readable results."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from app import cli
from app.pipeline.runner import PipelineResult

TINY_PCAP = Path(__file__).parent / "fixtures" / "tiny.pcap"


def test_web_and_api_commands_start_their_factories(monkeypatch):
    calls = []
    monkeypatch.setattr("uvicorn.run", lambda *args, **kwargs: calls.append((args, kwargs)))

    assert cli.main(["web", "--host", "127.0.0.2", "--port", "9000"]) == 0
    assert cli.main(["api"]) == 0
    assert calls == [
        (("app.web.app:create_app",), {"factory": True, "host": "127.0.0.2", "port": 9000}),
        (("app.api.app:create_app",), {"factory": True, "host": "127.0.0.1", "port": 8000}),
    ]


def test_supervisor_command_delegates_to_existing_entrypoint(monkeypatch):
    called = []
    monkeypatch.setattr("app.agents.supervisor.main", lambda: called.append(True))

    assert cli.main(["agent-supervisor"]) == 0
    assert called == [True]


def test_analyze_uses_offline_options_and_emits_json(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: False)

    def fake_run(pcap_path, case_id, options, progress):
        calls.append((pcap_path, case_id, options, progress))
        return PipelineResult(case_id=case_id, packet_count=4, stages_run=["pcap_count"])

    monkeypatch.setattr("app.pipeline.runner.run_pipeline", fake_run)

    assert cli.main(["analyze", str(TINY_PCAP), "--case-id", "sample", "--no-zeek", "--no-carve"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output == PipelineResult(case_id="sample", packet_count=4, stages_run=["pcap_count"]).to_dict()
    assert calls[0][0] == str(TINY_PCAP.resolve())
    assert calls[0][1] == "sample"
    options = calls[0][2]
    assert not options.osint_enabled and not options.llm_enabled
    assert options.egress_policy.value == "offline"
    assert not options.do_zeek and not options.do_carve


def test_analyze_rejects_missing_capture(capsys, tmp_path):
    assert cli.main(["analyze", str(tmp_path / "missing.pcap")]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_analyze_refuses_docker_socket_before_parsing(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr("app.security.capture_guard._configured_sockets", set())
    socket = tmp_path / "docker.sock"
    socket.touch()
    monkeypatch.setenv("PCAP_HUNTER_DOCKER_SOCKET", str(socket))

    def blocked(*args, **kwargs):
        pytest.fail("The CLI must refuse to start the parser")

    monkeypatch.setattr("app.pipeline.runner.run_pipeline", blocked)
    assert cli.main(["analyze", str(TINY_PCAP)]) == 1
    assert "Docker socket" in caplog.text


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is required for a real capture parse")
def test_analyze_tiny_capture_through_real_tshark(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: False)

    assert cli.main(["analyze", str(TINY_PCAP), "--no-zeek", "--no-carve"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["case_id"] == "tiny"
    assert output["packet_count"] > 0
    assert "pcap_count" in output["stages_run"]
    assert "pyshark_pass" in output["stages_run"]
