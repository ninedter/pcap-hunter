"""Compose upload temp storage must match the runtime image's owned directory."""

from __future__ import annotations

from pathlib import Path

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
