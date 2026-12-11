"""Parser children receive a minimal environment and OS resource limits."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.security.parser_exec import parser_command, parser_environment


def _assert_isolated(cmd: list[str], kwargs: dict, expected_tool: str) -> None:
    assert cmd[:2] == [sys.executable, "-I"]
    assert cmd[2].endswith("/app/security/rlimit_exec.py")
    assert cmd[cmd.index("--") + 1] == expected_tool
    env = kwargs["env"]
    assert env["PATH"]
    assert Path(env["HOME"]).is_dir()
    assert Path(env["HOME"]).stat().st_mode & 0o777 == 0o700
    assert not {"PCAP_HUNTER_API_KEY", "VT_KEY", "ANTHROPIC_API_KEY"} & env.keys()
    assert "preexec_fn" not in kwargs


def test_parser_child_cannot_read_parent_secrets(monkeypatch):
    for name in ("PCAP_HUNTER_API_KEY", "VT_KEY", "ANTHROPIC_API_KEY", "LC_SERVICE_TOKEN", "LC_FOO_KEY"):
        monkeypatch.setenv(name, "secret")
    monkeypatch.setenv("LC_NUMERIC", "C")
    argv, env = parser_command([sys.executable, "-c", "import os,json; print(json.dumps(dict(os.environ)))"])

    child = subprocess.run(argv, env=env, check=True, capture_output=True, text=True, timeout=10)
    seen = json.loads(child.stdout)

    assert not {"PCAP_HUNTER_API_KEY", "VT_KEY", "ANTHROPIC_API_KEY", "LC_SERVICE_TOKEN", "LC_FOO_KEY"} & seen.keys()
    assert seen["LC_NUMERIC"] == "C"
    assert seen["HOME"] == env["HOME"]


@pytest.mark.parametrize("target_kind", ["missing", "not_executable"])
def test_launcher_reports_exec_failure_with_distinct_exit_code(tmp_path, target_kind):
    target = tmp_path / "unavailable-parser"
    if target_kind == "not_executable":
        target.write_text("not executable", encoding="utf-8")
        target.chmod(0o644)

    argv, env = parser_command([str(target)])
    child = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=10)

    assert child.returncode == 127
    assert "parser exec failed:" in child.stderr


def test_parser_environment_keeps_native_library_path_but_rehomes_user_config(monkeypatch, tmp_path):
    monkeypatch.setenv("LD_LIBRARY_PATH", "/opt/zeek/lib:/opt/wireshark/lib")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "personal-config"))
    monkeypatch.setenv("WIRESHARK_CONFIG_DIR", str(tmp_path / "personal-wireshark"))

    env = parser_environment()

    assert env["LD_LIBRARY_PATH"] == "/opt/zeek/lib:/opt/wireshark/lib"
    assert env["XDG_CONFIG_HOME"].startswith(env["HOME"])
    assert env["WIRESHARK_CONFIG_DIR"].startswith(env["HOME"])


@pytest.mark.skipif(os.name != "posix", reason="POSIX resource limits")
def test_parser_child_has_core_and_open_file_limits(monkeypatch):
    import resource

    from app import config as C

    monkeypatch.setattr(C, "PARSER_RLIMIT_NOFILE", 64)
    requested = {
        "CORE": 0,
        "NOFILE": C.PARSER_RLIMIT_NOFILE,
        "FSIZE": C.PARSER_RLIMIT_FSIZE_BYTES,
        "AS": C.PARSER_RLIMIT_AS_BYTES,
    }
    expected = {
        name: min(value, resource.getrlimit(getattr(resource, f"RLIMIT_{name}"))[1])
        if resource.getrlimit(getattr(resource, f"RLIMIT_{name}"))[1] != resource.RLIM_INFINITY
        else value
        for name, value in requested.items()
        if hasattr(resource, f"RLIMIT_{name}") and (name != "AS" or sys.platform != "darwin")
    }
    argv, env = parser_command(
        [
            sys.executable,
            "-c",
            "import json,resource; print(json.dumps({name: resource.getrlimit(getattr(resource, 'RLIMIT_' + name)) "
            "for name in ('CORE', 'NOFILE', 'FSIZE', 'AS') if hasattr(resource, 'RLIMIT_' + name)}))",
        ]
    )

    child = subprocess.run(argv, env=env, check=True, capture_output=True, text=True, timeout=10)
    limits = json.loads(child.stdout)

    for name, ceiling in expected.items():
        assert limits[name] == [ceiling, ceiling], name


def test_zeek_json_and_ascii_attempts_are_isolated(monkeypatch, tmp_path):
    from app.pipeline import zeek

    monkeypatch.setattr(zeek, "find_bin", lambda *args, **kwargs: "/usr/bin/zeek")
    seen = []

    def fake_run(cmd, **kwargs):
        _assert_isolated(cmd, kwargs, "/usr/bin/zeek")
        seen.append(cmd)
        if len(seen) == 1:
            raise subprocess.CalledProcessError(1, cmd, stderr="json unsupported")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(zeek.subprocess, "run", fake_run)
    zeek.run_zeek("fixture.pcap", str(tmp_path))
    assert len(seen) == 2


def test_both_packet_count_commands_are_isolated(monkeypatch):
    from app.pipeline import pcap_count

    monkeypatch.setattr(pcap_count, "find_bin", lambda name, **kwargs: f"/usr/bin/{name}")
    seen = []

    def fake_run(cmd, **kwargs):
        expected = "/usr/bin/capinfos" if not seen else "/usr/bin/tshark"
        _assert_isolated(cmd, kwargs, expected)
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "not a count" if len(seen) == 1 else "1\t1\n", "")

    monkeypatch.setattr(pcap_count.subprocess, "run", fake_run)
    assert pcap_count.count_packets_fast("fixture.pcap") == 1
    assert len(seen) == 2


@pytest.mark.parametrize("stage", ["pyshark", "carve", "tls"])
def test_streaming_parser_commands_are_isolated(monkeypatch, tmp_path, stage):
    from app.pipeline import carve, pyshark_pass, tls_certs

    source = tmp_path / "fixture.pcap"
    source.write_bytes(b"capture")
    module = {"pyshark": pyshark_pass, "carve": carve, "tls": tls_certs}[stage]
    monkeypatch.setattr("app.utils.common.find_bin", lambda *args, **kwargs: "/usr/bin/tshark")
    monkeypatch.setattr(module, "find_bin", lambda *args, **kwargs: "/usr/bin/tshark", raising=False)
    # The frame-field probe is its own child, covered below; where /usr/bin/tshark exists it would launch here too.
    monkeypatch.setattr(pyshark_pass, "frame_fields", lambda binary: frozenset())
    seen = []

    def fake_popen(cmd, **kwargs):
        _assert_isolated(cmd, kwargs, "/usr/bin/tshark")
        seen.append(cmd)
        raise OSError("stop after launch inspection")

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    if stage == "pyshark":
        pyshark_pass.parse_pcap_pyshark(str(source), 10, None, 1)
    elif stage == "carve":
        with pytest.raises(carve.CarveError):
            carve.carve_http_payloads(str(source), str(tmp_path / "carved"))
    else:
        assert tls_certs.extract_certificates_tshark(str(source)) == []
    assert len(seen) == 1


def test_frame_field_probe_is_isolated(monkeypatch):
    from app.pipeline import process_info

    seen = []

    def fake_run(cmd, **kwargs):
        _assert_isolated(cmd, kwargs, "/usr/bin/tshark")
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, b"F\tFrame\tframe.encap_type\tFT_INT16\n", b"")

    monkeypatch.setattr(process_info.subprocess, "run", fake_run)
    # Uncached, so no earlier probe answers for this binary.
    assert process_info._frame_fields.__wrapped__("/usr/bin/tshark", 0) == frozenset({process_info.ENCAP})
    assert len(seen) == 1
    assert seen[0][-2:] == ["-G", "fields,frame."]


def test_openssl_fallback_is_isolated(monkeypatch):
    from app.pipeline import tls_certs

    def fake_run(cmd, **kwargs):
        _assert_isolated(cmd, kwargs, "openssl")
        return subprocess.CompletedProcess(cmd, 1, b"", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert tls_certs._parse_cert_with_openssl_fallback(b"not-a-certificate") == {}


def test_live_capture_and_interface_probe_are_isolated(monkeypatch, tmp_path):
    from app.pipeline import capture

    monkeypatch.setattr(capture, "find_bin", lambda *args, **kwargs: "/usr/bin/tshark")

    def fake_run(cmd, **kwargs):
        _assert_isolated(cmd, kwargs, "/usr/bin/tshark")
        return subprocess.CompletedProcess(cmd, 0, "1. en0 (Ethernet)\n", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert capture.list_interfaces() == ["en0"]
    monkeypatch.setattr(capture.LiveCapture, "_validate_interface", staticmethod(lambda interface: None))

    def fake_popen(cmd, **kwargs):
        _assert_isolated(cmd, kwargs, "/usr/bin/tshark")
        raise OSError("stop after launch inspection")

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    with pytest.raises(OSError):
        capture.LiveCapture("en0", str(tmp_path / "live.pcap")).start()


def test_provenance_version_probes_are_isolated(monkeypatch, tmp_path):
    from app.agents import provenance
    from app.database.models import Job

    source = tmp_path / "fixture.pcap"
    source.write_bytes(b"capture")
    monkeypatch.setattr(provenance.shutil, "which", lambda name: f"/usr/bin/{name}")
    seen = []

    def fake_run(cmd, **kwargs):
        _assert_isolated(cmd, kwargs, f"/usr/bin/{'tshark' if not seen else 'zeek'}")
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "version 1\n", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = provenance.capture_provenance(Job(id="job-1", pcap_path=str(source)), {"do_yara": False})
    assert result["tool_versions"]["tshark"] == "version 1"
    assert result["tool_versions"]["zeek"] == "version 1"
    assert len(seen) == 2
