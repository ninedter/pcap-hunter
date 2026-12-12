"""Guardrails for the Wolfi snapshot hardening that followed the v3.2.0 security review.

L-1: a missing or empty package list must stop the stage instead of installing nothing.
L-3: the snapshot helpers and package lists must not ship in the runtime image.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO_ROOT / "Dockerfile"
FETCH_SCRIPT = REPO_ROOT / "docker" / "fetch_wolfi_snapshot.sh"
PACKAGE_DIR = REPO_ROOT / "docker" / "wolfi-packages"
PACKAGE_STAGES = ("native-base", "python-builder", "runtime-base", "native-runtime", "runtime", "test")
BUILD_HELPERS = ("fetch_wolfi_snapshot.sh", "verify_wolfi_toolchain.sh", "wolfi-packages")
WORDS_ASSIGNMENT = re.compile(
    r"&& pkgs=\$\(sh /wolfi-build/fetch_wolfi_snapshot\.sh words /wolfi-build/wolfi-packages ([a-z-]+)\) && "
)


def _logical_lines(text: str) -> list[str]:
    logical: list[str] = []
    buffer = ""
    for line in text.splitlines():
        buffer = buffer + " " + line.strip() if buffer else line.strip()
        if buffer.endswith("\\"):
            buffer = buffer[:-1].rstrip()
            continue
        logical.append(buffer)
        buffer = ""
    if buffer:
        logical.append(buffer)
    return logical


def _stage(name: str) -> str:
    text = DOCKERFILE.read_text(encoding="utf-8")
    return text.split(f" AS {name}\n", 1)[1].split("\nFROM ", 1)[0]


def _apk_add_runs(text: str) -> list[str]:
    return [line for line in _logical_lines(text) if line.startswith("RUN ") and re.search(r"\bapk\b.* add ", line)]


# L-1 ------------------------------------------------------------------------


def test_every_package_list_is_resolved_and_checked_before_apk_add() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    runs = _apk_add_runs(dockerfile)
    assert len(runs) == 7, runs  # os-bootstrap plus the six package stages
    groups = []
    for run in runs:
        _, _, add_args = run.rpartition(" add ")
        # A command substitution used as an argument hides its exit status.
        assert "$(" not in add_args, run
        assert add_args.split(" && ", 1)[0].rstrip().endswith("$pkgs"), run
        match = WORDS_ASSIGNMENT.search(run)
        assert match, f"package list is not assigned and chained with &&: {run}"
        assert run.index(match.group(0)) < run.rindex(" add "), run
        groups.append(match.group(1))
    for group in groups:
        assert (PACKAGE_DIR / f"{group}.txt").is_file(), group
    assert sorted(groups) == sorted(path.stem for path in PACKAGE_DIR.glob("*.txt"))


def _run_stage_chain(group: str, package_dir: Path, tmp_path: Path) -> tuple[subprocess.CompletedProcess, Path]:
    """Run the Dockerfile's words-then-add chain with a recording apk stub."""
    calls = tmp_path / "apk-calls"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    apk = bin_dir / "apk"
    apk.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$APK_CALLS"\n', encoding="utf-8")
    apk.chmod(0o755)
    chain = (
        f'pkgs=$(sh "{FETCH_SCRIPT}" words "{package_dir}" {group}) '
        "&& apk add --no-cache --no-network $pkgs && echo installed"
    )
    completed = subprocess.run(
        ["sh", "-c", chain],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "APK_CALLS": str(calls)},
    )
    return completed, calls


def test_stage_chain_fails_before_apk_on_a_missing_list(tmp_path: Path) -> None:
    completed, calls = _run_stage_chain("runtime", tmp_path / "no-such-dir", tmp_path)
    assert completed.returncode != 0
    assert "package group is missing" in completed.stderr
    assert "installed" not in completed.stdout
    assert not calls.exists()


def test_stage_chain_fails_before_apk_on_an_empty_list(tmp_path: Path) -> None:
    packages = tmp_path / "packages"
    packages.mkdir()
    (packages / "runtime.txt").write_text("# every package was commented out\n\n", encoding="utf-8")
    completed, calls = _run_stage_chain("runtime", packages, tmp_path)
    assert completed.returncode != 0
    assert "package group is empty" in completed.stderr
    assert not calls.exists()


def test_stage_chain_installs_the_listed_packages(tmp_path: Path) -> None:
    completed, calls = _run_stage_chain("runtime", PACKAGE_DIR, tmp_path)
    assert completed.returncode == 0, completed.stderr
    assert "installed" in completed.stdout
    recorded = calls.read_text(encoding="utf-8").split()
    assert "python-3.13>=3.13.18_git20261030-r0" in recorded
    assert "py3-pip-wheel>=26.2.2-r2" in recorded


# L-3 ------------------------------------------------------------------------


def test_snapshot_helpers_stay_in_os_bootstrap() -> None:
    bootstrap = _stage("os-bootstrap")
    for helper in BUILD_HELPERS:
        assert f"/wolfi-build/{helper}" in bootstrap, helper
    # Nothing under /wolfi-build is copied into the root filesystem the runtime is built from.
    rootfs_copies = [
        line for line in _logical_lines(bootstrap) if re.search(r"\bcp\b[^&]*/wolfi-build/[^&]*/rootfs", line)
    ]
    assert rootfs_copies == []
    assert "/rootfs/usr/local" not in bootstrap
    # Only provenance files enter the image root.
    for provenance in ("wolfi-resolved-packages.txt", "wolfi-toolchain-id"):
        assert f"/rootfs/usr/share/pcap-hunter/{provenance}" in bootstrap, provenance

    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    after_bootstrap = dockerfile.split("FROM scratch AS os-base", 1)[1]
    for helper in BUILD_HELPERS:
        assert f"/usr/local/bin/{helper}" not in after_bootstrap, helper
        assert f"/usr/local/lib/{helper}" not in after_bootstrap, helper
    for line in _logical_lines(after_bootstrap):
        if line.startswith(("COPY ", "ADD ")):
            assert not any(f"docker/{helper}" in line for helper in BUILD_HELPERS), line


def test_package_stages_mount_the_helpers_read_only() -> None:
    mount = "--mount=type=bind,from=os-bootstrap,source=/wolfi-build,target=/wolfi-build,ro"
    for name in PACKAGE_STAGES:
        stage = _stage(name)
        runs = [line for line in _logical_lines(stage) if "/wolfi-build/" in line]
        assert runs, name
        for run in runs:
            assert run.startswith("RUN --network=none "), (name, run)
            assert mount in run, (name, run)
