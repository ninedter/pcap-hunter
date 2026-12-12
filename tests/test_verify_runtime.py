"""Regression tests for Wolfi native loader diagnostics."""

import os
import re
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
_TOOLCHAIN_ID = "/usr/share/pcap-hunter/wolfi-toolchain-id"
_BUILD_PIN = "/usr/share/pcap-hunter/wolfi-build-pin"
_CAPTURED = "a" * 64
_OTHER = "b" * 64
_INSTALLED = "P:libxml2\nV:2.15.4\n\nP:libpcap\nV:1.10.7\n\nP:c-ares\nV:1.34.9\n"
_PINNED = f"# packages resolved from APKINDEX {_CAPTURED}\nc-ares 1.34.9\nlibpcap 1.10.7\nlibxml2 2.15.4\n"


def _image_files(build_pin=_CAPTURED, **overrides):
    """The files a runtime image built from this Dockerfile carries."""
    files = {
        _OS_RELEASE: "ID=wolfi\n",
        _APK_DB: _INSTALLED,
        _PINNED_LIST: _PINNED,
        _TOOLCHAIN_ID: f"{_CAPTURED}\n",
        _BUILD_PIN: f"{build_pin}\n",
    }
    files.update(overrides)
    return {path: text for path, text in files.items() if text is not None}


def _fake_runtime_files(monkeypatch, files):
    """Serve verify()'s runtime files from ``files`` only, whatever exists on this machine.

    The runtime image ships the Wolfi snapshot record and a developer host
    does not, so reading the real filesystem would test a different case on each.
    """

    def read_text(path, *args, **kwargs):
        try:
            return files[str(path)]
        except KeyError:
            raise FileNotFoundError(str(path)) from None

    monkeypatch.setattr(verify_runtime.Path, "read_text", read_text)
    monkeypatch.setattr(verify_runtime.Path, "is_file", lambda path: str(path) in files)
    # The build-helper search walks real directories; keep it off this machine's /usr/local.
    monkeypatch.setattr(verify_runtime, "BUILD_HELPER_SEARCH_ROOTS", ())
    monkeypatch.setattr(verify_runtime, "BUILD_ONLY_PATHS", ())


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


@pytest.mark.parametrize("build_pin", [_CAPTURED, "unpinned"], ids=["pinned-image", "unpinned-local-image"])
@pytest.mark.parametrize("missing_parser", ["tshark", "zeek"])
def test_verify_checks_linkage_before_running_each_parser(monkeypatch, missing_parser, build_pin):
    _fake_runtime_files(monkeypatch, _image_files(build_pin))
    _stub_parsers(monkeypatch, missing_parser)
    with pytest.raises(RuntimeError, match=rf"{missing_parser}.*libzstd\.so\.1"):
        verify_runtime.verify()


def test_verify_rejects_package_outside_pinned_snapshot(monkeypatch):
    _fake_runtime_files(
        monkeypatch, _image_files(**{_PINNED_LIST: _PINNED.replace("libpcap 1.10.7", "libpcap 1.10.6")})
    )
    _stub_parsers(monkeypatch)
    with pytest.raises(RuntimeError, match=r"libpcap 1\.10\.7 is outside the pinned Wolfi snapshot"):
        verify_runtime.verify()


@pytest.mark.parametrize("missing", [_PINNED_LIST, _TOOLCHAIN_ID, _BUILD_PIN])
@pytest.mark.parametrize("expected_pin", [None, "unpinned", _CAPTURED])
def test_verify_requires_every_snapshot_provenance_file(monkeypatch, missing, expected_pin):
    """L-2: an image without the snapshot record fails; it is never a reason to skip the check."""
    build_pin = "unpinned" if expected_pin == "unpinned" else _CAPTURED
    _fake_runtime_files(monkeypatch, _image_files(build_pin, **{missing: None}))
    _stub_parsers(monkeypatch)
    with pytest.raises(RuntimeError, match=rf"Missing Wolfi snapshot provenance: {missing}"):
        verify_runtime.verify(expected_pin)


@pytest.mark.parametrize(
    ("build_pin", "expected_pin"),
    [(_CAPTURED, None), (_CAPTURED, _CAPTURED), ("unpinned", None), ("unpinned", "unpinned")],
    ids=["pinned-no-expectation", "pinned-gate", "unpinned-no-expectation", "unpinned-local-build"],
)
def test_verify_accepts_a_consistent_snapshot(monkeypatch, build_pin, expected_pin):
    _fake_runtime_files(monkeypatch, _image_files(build_pin))
    pinned, snapshot = verify_runtime.wolfi_snapshot(expected_pin)
    assert pinned == {"c-ares": "1.34.9", "libpcap": "1.10.7", "libxml2": "2.15.4"}
    assert snapshot == {"toolchain_id": _CAPTURED, "build_pin": build_pin}


@pytest.mark.parametrize(
    ("build_pin", "expected_pin", "message"),
    [
        ("unpinned", _CAPTURED, "built with Wolfi pin unpinned, expected"),
        (_CAPTURED, _OTHER, f"built with Wolfi pin {_CAPTURED}, expected {_OTHER}"),
        (_CAPTURED, "unpinned", f"built with Wolfi pin {_CAPTURED}, expected unpinned"),
        (_OTHER, None, f"build pin {_OTHER} does not match captured APKINDEX {_CAPTURED}"),
        (_OTHER, _OTHER, f"build pin {_OTHER} does not match captured APKINDEX {_CAPTURED}"),
        ("", None, "Invalid Wolfi build pin marker"),
        ("latest", None, "Invalid Wolfi build pin marker"),
        (_CAPTURED, "x" * 64, "Invalid expected Wolfi pin"),
    ],
    ids=[
        "unpinned-image-at-publish-gate",
        "other-pin-at-publish-gate",
        "pinned-image-claimed-unpinned",
        "marker-disagrees-with-index",
        "marker-and-gate-agree-but-index-differs",
        "empty-marker",
        "non-sha-marker",
        "malformed-gate-pin",
    ],
)
def test_verify_rejects_an_inconsistent_snapshot(monkeypatch, build_pin, expected_pin, message):
    _fake_runtime_files(monkeypatch, _image_files(build_pin))
    _stub_parsers(monkeypatch)
    with pytest.raises(RuntimeError, match=re.escape(message)):
        verify_runtime.verify(expected_pin)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({_TOOLCHAIN_ID: "not-a-digest\n"}, "Invalid captured Wolfi APKINDEX id"),
        ({_PINNED_LIST: _PINNED.replace(_CAPTURED, _OTHER)}, "does not name the captured APKINDEX"),
        ({_PINNED_LIST: ""}, "does not name the captured APKINDEX"),
        ({_PINNED_LIST: f"# packages resolved from APKINDEX {_CAPTURED}\n"}, "Resolved Wolfi package list is empty"),
    ],
    ids=["bad-captured-id", "list-from-another-index", "empty-list-file", "header-only-list"],
)
def test_verify_rejects_a_damaged_snapshot_record(monkeypatch, overrides, message):
    _fake_runtime_files(monkeypatch, _image_files(**overrides))
    _stub_parsers(monkeypatch)
    with pytest.raises(RuntimeError, match=re.escape(message)):
        verify_runtime.verify()


def test_main_passes_the_wolfi_pin_flag(monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(verify_runtime, "verify", lambda expected_pin=None: seen.append(expected_pin) or {"ok": 1})
    verify_runtime.main(["--wolfi-pin", _CAPTURED])
    verify_runtime.main([])
    assert seen == [_CAPTURED, None]
    assert '"ok": 1' in capsys.readouterr().out


def _image_tree(tmp_path):
    app = tmp_path / "app"
    (app / "app" / "web").mkdir(parents=True)
    (app / "app" / "web" / "app.py").write_text("", encoding="utf-8")
    usr_local = tmp_path / "usr-local"
    (usr_local / "lib").mkdir(parents=True)
    return app, usr_local


def test_build_helper_check_passes_a_clean_image(tmp_path):
    app, usr_local = _image_tree(tmp_path)
    missing = tmp_path / "not-there"
    assert verify_runtime.build_helpers_in_image((app, usr_local, missing), (tmp_path / "wolfi-build",)) == []


@pytest.mark.parametrize(
    "relative",
    [
        "app/docker/fetch_wolfi_snapshot.sh",
        "app/docker/verify_wolfi_toolchain.sh",
        "app/docker/wolfi-packages",
        "usr-local/bin/fetch_wolfi_snapshot.sh",
        "usr-local/lib/wolfi-packages",
    ],
)
def test_build_helper_check_finds_a_helper_anywhere_under_the_roots(tmp_path, relative):
    """I-4: the check reads the real image, not the Dockerfile text."""
    app, usr_local = _image_tree(tmp_path)
    target = tmp_path / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.name == "wolfi-packages":
        target.mkdir()
        (target / "runtime.txt").write_text("zlib\n", encoding="utf-8")
    else:
        target.write_text("#!/bin/sh\n", encoding="utf-8")
    assert verify_runtime.build_helpers_in_image((app, usr_local), ()) == [str(target)]


def test_build_helper_check_rejects_build_only_directories(tmp_path):
    app, usr_local = _image_tree(tmp_path)
    build_dir = tmp_path / "wolfi-build"
    build_dir.mkdir()
    dangling = tmp_path / "wolfi-snapshot"
    dangling.symlink_to(tmp_path / "gone")
    found = verify_runtime.build_helpers_in_image((app, usr_local), (build_dir, dangling, tmp_path / "absent"))
    assert found == sorted([str(build_dir), str(dangling)])


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a mode-000 directory")
def test_build_helper_check_fails_closed_on_an_unreadable_directory(tmp_path):
    app, usr_local = _image_tree(tmp_path)
    locked = app / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        with pytest.raises(RuntimeError, match=r"Cannot inspect .*locked for build helpers"):
            verify_runtime.build_helpers_in_image((app, usr_local), ())
    finally:
        locked.chmod(0o755)


def test_verify_rejects_an_image_carrying_build_helpers(monkeypatch):
    _fake_runtime_files(monkeypatch, _image_files())
    _stub_parsers(monkeypatch)
    monkeypatch.setattr(verify_runtime, "build_helpers_in_image", lambda: ["/app/docker/fetch_wolfi_snapshot.sh"])
    with pytest.raises(RuntimeError, match=r"Wolfi build helpers are in the runtime image: /app/docker/fetch_wolfi"):
        verify_runtime.verify(_CAPTURED)


def test_runtime_roots_cover_the_places_a_copy_could_land():
    assert {str(path) for path in verify_runtime.BUILD_HELPER_SEARCH_ROOTS} == {"/app", "/usr/local"}
    assert {str(path) for path in verify_runtime.BUILD_ONLY_PATHS} == {
        "/wolfi-build",
        "/wolfi-snapshot",
        "/usr/local/wolfi-snapshot",
    }
    assert set(verify_runtime.BUILD_HELPER_NAMES) == {
        "fetch_wolfi_snapshot.sh",
        "verify_wolfi_toolchain.sh",
        "wolfi-packages",
    }
