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


_OS_RELEASE = "/etc/os-release"
_APK_DB = "/lib/apk/db/installed"
_PINNED_LIST = "/usr/share/pcap-hunter/wolfi-resolved-packages.txt"
_INSTALLED = "P:libxml2\nV:2.15.4\n\nP:libpcap\nV:1.10.7\n\nP:c-ares\nV:1.34.9\n"
_PINNED = "# packages resolved from APKINDEX abc123\nc-ares 1.34.9\nlibpcap 1.10.7\nlibxml2 2.15.4\n"


def _fake_runtime_files(monkeypatch, files):
    """Serve verify()'s runtime files from ``files`` only, whatever exists on this machine.

    The release image ships the pinned Wolfi list and a developer host does
    not, so reading the real filesystem would test a different branch on each.
    """

    def read_text(path, *args, **kwargs):
        try:
            return files[str(path)]
        except KeyError:
            raise FileNotFoundError(str(path)) from None

    monkeypatch.setattr(verify_runtime.Path, "read_text", read_text)
    monkeypatch.setattr(verify_runtime.Path, "is_file", lambda path: str(path) in files)


def _stub_parsers(monkeypatch, missing_parser=None):
    from PIL import features

    versions = {"tshark": "TShark 5.0.0", "zeek": "zeek 9.0.1"}
    monkeypatch.setattr(verify_runtime.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(verify_runtime.shutil, "which", lambda name: f"/usr/bin/{name}" if name in versions else None)
    monkeypatch.setattr(features, "version", lambda name: "4.7.2")
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: "=")

    def run(argv, **kwargs):
        name = verify_runtime.Path(argv[0]).name
        if kwargs.get("env", {}).get("LD_TRACE_LOADED_OBJECTS") == "1":
            return subprocess.CompletedProcess(argv, 0, stdout=_MISSING if name == missing_parser else _RESOLVED)
        assert name != missing_parser, f"attempted to run {name} before checking its linkage"
        return subprocess.CompletedProcess(argv, 0, stdout=versions[name])

    monkeypatch.setattr(subprocess, "run", run)


@pytest.mark.parametrize("pinned_list", [True, False], ids=["image-pinned-list", "no-pinned-list"])
@pytest.mark.parametrize("missing_parser", ["tshark", "zeek"])
def test_verify_checks_linkage_before_running_each_parser(monkeypatch, missing_parser, pinned_list):
    files = {_OS_RELEASE: "ID=wolfi\n", _APK_DB: _INSTALLED}
    if pinned_list:
        files[_PINNED_LIST] = _PINNED
    _fake_runtime_files(monkeypatch, files)
    _stub_parsers(monkeypatch, missing_parser)
    with pytest.raises(RuntimeError, match=rf"{missing_parser}.*libzstd\.so\.1"):
        verify_runtime.verify()


def test_verify_rejects_package_outside_pinned_snapshot(monkeypatch):
    _fake_runtime_files(
        monkeypatch,
        {
            _OS_RELEASE: "ID=wolfi\n",
            _APK_DB: _INSTALLED,
            _PINNED_LIST: _PINNED.replace("libpcap 1.10.7", "libpcap 1.10.6"),
        },
    )
    _stub_parsers(monkeypatch)
    with pytest.raises(RuntimeError, match=r"libpcap 1\.10\.7 is outside the pinned Wolfi snapshot"):
        verify_runtime.verify()
