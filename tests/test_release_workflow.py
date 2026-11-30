"""Structural guardrails for the GHCR release workflow."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
import yaml

DEFAULT_WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
WORKFLOW = Path(os.environ.get("PCAP_HUNTER_RELEASE_WORKFLOW", DEFAULT_WORKFLOW))
PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
UNTRUSTED_EXPRESSION = re.compile(r"\$\{\{\s*(?:inputs\.|github\.event\.|github\.ref_name)")


def _workflow() -> dict:
    if not WORKFLOW.is_file():
        # The existing CI test target copies tests/ but not .github/ into the image.
        if (
            "PCAP_HUNTER_RELEASE_WORKFLOW" not in os.environ
            and Path("/usr/share/pcap-hunter/verify_runtime.py").is_file()
        ):
            pytest.skip("release workflow is not mounted in the CI test image")
        pytest.fail(f"release workflow is missing: {WORKFLOW}")
    # BaseLoader keeps the GitHub Actions "on" key a string (YAML 1.1 SafeLoader treats it as a boolean).
    return yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def test_release_workflow_triggers_and_gates_publication() -> None:
    workflow = _workflow()
    assert workflow["on"]["push"]["tags"] == ["v*"]
    assert workflow["on"]["workflow_dispatch"]["inputs"]["tag"]["required"] == "true"
    assert '"$GITHUB_REF" != "refs/tags/$RELEASE_TAG"' in workflow["jobs"]["prepare"]["steps"][0]["run"]

    jobs = workflow["jobs"]
    assert jobs["publish"]["needs"] == "prepare"
    assert jobs["merge"]["needs"] == ["prepare", "publish"]
    assert {row["arch"] for row in jobs["publish"]["strategy"]["matrix"]["include"]} == {"amd64", "arm64"}

    steps = jobs["publish"]["steps"]
    names = [step.get("name") for step in steps]
    assert names.index("Scan resolved runtime and generate SBOM") < names.index("Push tested image by digest")
    assert names.index("Require complete release evidence") < names.index("Push tested image by digest")
    assert any("worker_isolation.py" in step.get("run", "") for step in steps)
    assert any("native_runtime.py" in step.get("run", "") for step in steps)
    assert any("verify_runtime.py" in step.get("run", "") for step in steps)
    assert any("--severity HIGH,CRITICAL --exit-code 1" in step.get("run", "") for step in steps)
    assert any("--scanners secret --exit-code 1" in step.get("run", "") for step in steps)
    assert any("--scanners misconfig" in step.get("run", "") for step in steps)
    assert any(
        step.get("with", {}).get("cache-from") == "type=gha,scope=pcap-hunter-${{ matrix.arch }}" for step in steps
    )


def test_release_workflow_uses_pinned_actions_and_scoped_permissions() -> None:
    workflow = _workflow()
    assert workflow["permissions"] == {"contents": "read"}

    for job_name, job in workflow["jobs"].items():
        permissions = job.get("permissions", {"contents": "read"})
        if job_name in {"publish", "merge"}:
            assert permissions == {
                "contents": "read",
                "packages": "write",
                "id-token": "write",
                "attestations": "write",
            }
        else:
            assert permissions == {"contents": "read"}

        for step in job["steps"]:
            if ref := step.get("uses"):
                assert PINNED_ACTION.fullmatch(ref), ref
                if ref.startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] == "false"
            if script := step.get("run"):
                assert not UNTRUSTED_EXPRESSION.search(script)


def test_release_workflow_attests_the_image_and_sbom() -> None:
    workflow = _workflow()
    publish_steps = workflow["jobs"]["publish"]["steps"]
    merge_steps = workflow["jobs"]["merge"]["steps"]

    assert sum(step.get("uses", "").startswith("actions/attest@") for step in publish_steps) == 2
    assert any(step.get("with", {}).get("sbom-path") == ".ci-evidence/sbom.json" for step in publish_steps)
    assert any(step.get("with", {}).get("push-to-registry") == "true" for step in publish_steps)
    assert any(step.get("uses", "").startswith("actions/attest@") for step in merge_steps)
    assert any("docker buildx imagetools create" in step.get("run", "") for step in merge_steps)
    digest_upload = next(step for step in publish_steps if step.get("name") == "Upload platform digest")
    assert digest_upload["with"]["include-hidden-files"] == "true"
