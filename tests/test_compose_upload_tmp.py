"""Compose must match the runtime image's owned directories and keep Docker socket access least-privileged."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml


def test_compose_upload_tmp_matches_runtime_image_directory():
    root = Path(__file__).resolve().parents[1]
    compose = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    upload_tmp = "/app/upload-tmp"
    volume_name = "pcap-hunter-upload-tmp"

    assert volume_name in compose["volumes"]
    assert compose["volumes"][volume_name] is None  # Default local volume, not a tmpfs driver.
    for service_name in ("pcap-hunter-ui", "pcap-hunter-api"):
        service = compose["services"][service_name]
        assert service["environment"]["TMPDIR"] == upload_tmp
        assert f"{volume_name}:{upload_tmp}" in service["volumes"]
        assert service["command"][0] == "uvicorn"

    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    excluded = {
        line.strip()
        for line in (root / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    assert ".dockerignore" not in excluded
    assert "Dockerfile" not in excluded
    assert "docker-compose.yml" not in excluded
    assert (
        "COPY --chown=runner:runner .dockerignore Dockerfile docker-compose.yml pyproject.toml Makefile ./"
        in dockerfile
    )
    runtime = dockerfile.split("FROM native-runtime AS runtime\n", 1)[1].split("FROM runtime AS test\n", 1)[0]
    assert f"mkdir -p /data /app/data {upload_tmp}" in runtime
    assert 'test "$(id -u runner)" = 1000' in runtime
    assert "chown -R runner:runner /app" in runtime
    assert f"chmod 0700 {upload_tmp}" in runtime
    assert "USER runner" in runtime


_ROOT = Path(__file__).resolve().parents[1]
_SOCKET_MOUNT = "/var/run/docker.sock:/var/run/docker.sock:ro"
_FAKE_DOCKER = """#!/bin/sh
printf '%s|%s\\n' "${DOCKER_GID-<unset>}" "$*" >> "$FAKE_DOCKER_LOG"
if [ "$1" = run ]; then
    [ -n "$FAKE_SOCKET_GID" ] || exit 1
    printf '%s\\n' "$FAKE_SOCKET_GID"
fi
"""


def test_socket_services_require_the_docker_group_instead_of_falling_back_to_root():
    compose = yaml.safe_load((_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    socket_services = {name for name, service in compose["services"].items() if _SOCKET_MOUNT in service["volumes"]}

    assert socket_services == {"pcap-hunter-jobs", "pcap-hunter-agent-worker"}
    for name, service in compose["services"].items():
        if name not in socket_services:
            assert "group_add" not in service, name
            continue
        (group,) = service["group_add"]
        # ``${VAR:?message}`` makes Compose stop when DOCKER_GID is unset or empty; ``${VAR:-0}`` granted root.
        assert re.fullmatch(r"\$\{DOCKER_GID:\?[^}]+\}", group), (name, group)


@pytest.mark.skipif(shutil.which("docker") is None, reason="Docker CLI is unavailable")
def test_compose_refuses_to_load_without_docker_gid():
    env = {key: value for key, value in os.environ.items() if key != "DOCKER_GID"}
    command = ["docker", "compose", "--project-directory", str(_ROOT), "-f", str(_ROOT / "docker-compose.yml")]
    probe = subprocess.run([*command, "version"], capture_output=True, text=True, env=env, check=False)
    if probe.returncode != 0:
        pytest.skip("Docker Compose plugin is unavailable")

    missing = subprocess.run([*command, "config", "--quiet"], capture_output=True, text=True, env=env, check=False)
    assert missing.returncode != 0
    assert "DOCKER_GID" in missing.stderr

    configured = subprocess.run(
        [*command, "config", "--format", "json"],
        capture_output=True,
        text=True,
        env={**env, "DOCKER_GID": "991"},
        check=False,
    )
    assert configured.returncode == 0, configured.stderr
    services = json.loads(configured.stdout)["services"]
    assert services["pcap-hunter-jobs"]["group_add"] == ["991"]
    assert services["pcap-hunter-agent-worker"]["group_add"] == ["991"]


def _make_compose_runner(tmp_path: Path, target: str, expected: str):
    """Return a runner for the ``make -n <target>`` Compose line under a fake ``docker`` that logs each call."""
    dry_run = subprocess.run(
        ["make", "--no-print-directory", "-n", target], cwd=_ROOT, capture_output=True, text=True, check=True
    )
    (compose_line,) = [line for line in dry_run.stdout.splitlines() if line.endswith(f"docker {expected}")]
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "docker").write_text(_FAKE_DOCKER, encoding="utf-8")
    (fake_bin / "docker").chmod(0o755)
    log = tmp_path / "docker.log"

    def run(**overrides: str) -> list[list[str]]:
        log.write_text("", encoding="utf-8")
        env = {"PATH": f"{fake_bin}{os.pathsep}/usr/bin{os.pathsep}/bin", "FAKE_DOCKER_LOG": str(log), **overrides}
        subprocess.run(["sh", "-c", compose_line], env=env, check=True)
        return [line.split("|", 1) for line in log.read_text(encoding="utf-8").splitlines()]

    return run


@pytest.mark.skipif(shutil.which("make") is None, reason="make is unavailable")
def test_make_docker_up_passes_the_socket_group_seen_inside_a_container(tmp_path):
    expected = "compose up -d pcap-hunter-ui"
    run = _make_compose_runner(tmp_path, "docker-up", expected)

    # No manual step: the group comes from the image's view of the mounted socket (0 on Docker Desktop).
    lookup, compose = run(FAKE_SOCKET_GID="0")
    assert lookup[1].startswith("run --rm --pull never --network none ")
    assert f"-v {_SOCKET_MOUNT} pcap-hunter:latest " in lookup[1]
    assert compose == ["0", expected]

    # An exported DOCKER_GID wins and skips the lookup.
    assert run(DOCKER_GID="991", FAKE_SOCKET_GID="0") == [["991", expected]]

    # A failed lookup passes an empty value, which Compose's ``:?`` rejects instead of using group 0.
    assert run(FAKE_SOCKET_GID="")[-1][0] == ""


@pytest.mark.skipif(shutil.which("make") is None, reason="make is unavailable")
def test_make_docker_down_needs_neither_the_image_nor_a_real_group(tmp_path):
    run = _make_compose_runner(tmp_path, "docker-down", "compose down")

    # ``down`` starts no container, so it skips the image lookup (which needs a local image) and passes a
    # placeholder that only satisfies Compose's ``:?`` check. It is never group 0 or another numeric group.
    ((placeholder, args),) = run(FAKE_SOCKET_GID="")
    assert args == "compose down"
    assert placeholder and not placeholder.isdigit()

    # An exported DOCKER_GID still wins.
    assert run(DOCKER_GID="991") == [["991", "compose down"]]
