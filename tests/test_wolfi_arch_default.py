"""A plain local `docker build` picks the Wolfi apk arch from the build platform.

v3.2.0 defaulted WOLFI_APK_ARCH to x86_64 in every stage. The snapshot
fetcher's arch check then stopped every argument-free build on arm64 hosts
(`make docker-up`, `make docker-verify`, `docker compose build`). CI and
release pass the apk name explicitly and must keep working unchanged.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO_ROOT / "Dockerfile"
FETCH_SCRIPT = REPO_ROOT / "docker" / "fetch_wolfi_snapshot.sh"
VERIFY_SCRIPT = REPO_ROOT / "docker" / "verify_wolfi_toolchain.sh"
# BuildKit TARGETARCH or an explicit apk name -> the apk arch the scripts use.
MAPPING = {"amd64": "x86_64", "arm64": "aarch64", "x86_64": "x86_64", "aarch64": "aarch64"}
UNSUPPORTED = ("", "386", "arm", "ppc64le", "riscv64", "s390x", "AMD64", "x86-64")


def _stages() -> list[tuple[str, list[str]]]:
    stages: list[tuple[str, list[str]]] = []
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^FROM\s+\S+(?:\s+AS\s+(\S+))?", line)
        if match:
            stages.append((match.group(1) or "", []))
        elif stages:
            stages[-1][1].append(line.strip())
    return stages


def test_no_stage_hard_codes_an_apk_arch_default() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    assert not re.search(r"^ARG\s+WOLFI_APK_ARCH=(?!\$\{TARGETARCH\}$)", dockerfile, re.MULTILINE)
    declaring = []
    for name, lines in _stages():
        args = [line for line in lines if line.startswith("ARG WOLFI_APK_ARCH")]
        if not args:
            assert not any("$WOLFI_APK_ARCH" in line for line in lines), name
            continue
        declaring.append(name)
        assert args == ["ARG WOLFI_APK_ARCH=${TARGETARCH}"], (name, args)
        # TARGETARCH must be in scope in this stage before the default reads it.
        assert "ARG TARGETARCH" in lines[: lines.index(args[0])], name
    assert declaring == [
        "os-bootstrap",
        "native-base",
        "python-builder",
        "runtime-base",
        "native-runtime",
        "runtime",
        "test",
    ]


def _fake_apk(tmp_path: Path, container_arch: str) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    apk = bin_dir / "apk"
    apk.write_text(
        f'#!/bin/sh\nif [ "$1" = "--print-arch" ]; then echo {container_arch}; exit 0; fi\nexit 97\n',
        encoding="utf-8",
    )
    apk.chmod(0o755)
    return {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}


@pytest.mark.parametrize("requested", sorted(MAPPING))
def test_fetch_maps_the_requested_arch_and_still_checks_the_container(tmp_path: Path, requested: str) -> None:
    expected = MAPPING[requested]
    other = "aarch64" if expected == "x86_64" else "x86_64"
    completed = subprocess.run(
        ["sh", str(FETCH_SCRIPT), "fetch", "unpinned", requested, str(tmp_path / "snap"), str(tmp_path)],
        check=False,
        capture_output=True,
        text=True,
        env=_fake_apk(tmp_path, other),
    )
    assert completed.returncode == 1
    assert f"container arch {other} does not match {expected}" in completed.stderr


@pytest.mark.parametrize("requested", UNSUPPORTED)
def test_fetch_rejects_any_other_arch(tmp_path: Path, requested: str) -> None:
    completed = subprocess.run(
        ["sh", str(FETCH_SCRIPT), "fetch", "unpinned", requested, str(tmp_path / "snap"), str(tmp_path)],
        check=False,
        capture_output=True,
        text=True,
        env=_fake_apk(tmp_path, "aarch64"),
    )
    assert completed.returncode == 1
    assert f"unsupported apk arch {requested}\n" in completed.stderr


@pytest.mark.parametrize("requested", sorted(MAPPING))
def test_pinned_verifier_reads_the_mapped_snapshot_directory(tmp_path: Path, requested: str) -> None:
    payload = b"captured-index"
    snapshot = tmp_path / "wolfi-snapshot" / MAPPING[requested] / "APKINDEX.tar.gz"
    snapshot.parent.mkdir(parents=True)
    snapshot.write_bytes(payload)
    # The verifier only looks at fixed image paths; point it at the mapped file the way the image would.
    script = tmp_path / "verify.sh"
    script.write_text(
        VERIFY_SCRIPT.read_text(encoding="utf-8").replace("/usr/local/wolfi-snapshot/", f"{tmp_path}/wolfi-snapshot/"),
        encoding="utf-8",
    )
    env = {key: value for key, value in os.environ.items() if key != "WOLFI_APKINDEX_FILE"}
    completed = subprocess.run(
        ["sh", str(script), hashlib.sha256(payload).hexdigest(), requested],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert completed.returncode == 0, completed.stderr


@pytest.mark.parametrize("requested", UNSUPPORTED)
def test_pinned_verifier_rejects_any_other_arch(requested: str) -> None:
    completed = subprocess.run(
        ["sh", str(VERIFY_SCRIPT), "a" * 64, requested],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 1
    assert f"unsupported apk arch {requested}\n" in completed.stderr
