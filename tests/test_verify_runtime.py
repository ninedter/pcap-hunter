"""Regression tests for Wolfi native loader diagnostics."""

import subprocess

import pytest

from docker import verify_runtime

# Linux glibc LD_TRACE_LOADED_OBJECTS output. A missing object can still
# leave the trace command with exit status zero.
_RESOLVED = """	linux-vdso.so.1 (0x0000ffffa3dba000)
	libzstd.so.1 => /usr/lib/libzstd.so.1 (0x0000ffffa3cc0000)
	/lib/ld-linux-aarch64.so.1 (0x0000ffffa3d80000)
"""
_MISSING = """	linux-vdso.so.1 (0x0000ffffa3dba000)
	libzstd.so.1 => not found
	liblz4.so.1 => not found
	/lib/ld-linux-aarch64.so.1 (0x0000ffffa3d80000)
"""


@pytest.mark.parametrize("parser", ["tshark", "zeek"])
def test_linkage_reports_all_missing_objects_even_on_success(monkeypatch, parser):
    executable = f"/opt/{parser}/bin/{parser}"
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout=_MISSING),
    )
    with pytest.raises(RuntimeError, match=rf"{parser}.*libzstd\.so\.1.*liblz4\.so\.1"):
        verify_runtime.linkage_output(executable)


def test_linkage_preserves_resolved_paths_for_abi_checks(monkeypatch):
    def trace(argv, **kwargs):
        assert argv == ["/opt/wireshark/bin/tshark"]
        assert kwargs["env"]["LD_TRACE_LOADED_OBJECTS"] == "1"
        assert kwargs["stderr"] == subprocess.STDOUT
        return subprocess.CompletedProcess(argv, 0, stdout=_RESOLVED)

    monkeypatch.setattr(subprocess, "run", trace)
    assert verify_runtime.linkage_output("/opt/wireshark/bin/tshark") == _RESOLVED


def test_linkage_rejects_loader_failure(monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 127, stdout="cannot execute: required file not found"),
    )
    with pytest.raises(RuntimeError, match=r"exit 127.*required file not found"):
        verify_runtime.linkage_output("/opt/zeek/bin/zeek")


@pytest.mark.parametrize("missing_parser", ["tshark", "zeek"])
def test_verify_checks_linkage_before_running_each_parser(monkeypatch, missing_parser):
    from PIL import features

    packages = "P:libxml2\nV:2.15.4\n\nP:libpcap\nV:1.10.7\n\nP:c-ares\nV:1.34.9\n"
    monkeypatch.setattr(
        verify_runtime.Path,
        "read_text",
        lambda path: "ID=wolfi\n" if path.name == "os-release" else packages,
    )
    monkeypatch.setattr(verify_runtime.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(verify_runtime.shutil, "which", lambda name: f"/usr/bin/{name}" if name in versions else None)
    monkeypatch.setattr(features, "version", lambda name: "4.7.2")
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: "=")
    versions = {"tshark": "TShark 4.6.9", "zeek": "zeek 9.0.1"}

    def run(argv, **kwargs):
        name = verify_runtime.Path(argv[0]).name
        if kwargs.get("env", {}).get("LD_TRACE_LOADED_OBJECTS") == "1":
            return subprocess.CompletedProcess(argv, 0, stdout=_MISSING if name == missing_parser else _RESOLVED)
        assert name != missing_parser, f"attempted to run {name} before checking its linkage"
        return subprocess.CompletedProcess(argv, 0, stdout=versions[name])

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(RuntimeError, match=rf"{missing_parser}.*libzstd\.so\.1"):
        verify_runtime.verify()
