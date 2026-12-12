"""Structural guardrails for the GHCR release workflow."""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml

DEFAULT_WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
DEFAULT_ACCEPTANCE = Path(__file__).resolve().parents[1] / "scripts/ci_native_acceptance.sh"
WORKFLOW = Path(os.environ.get("PCAP_HUNTER_RELEASE_WORKFLOW", DEFAULT_WORKFLOW))
ACCEPTANCE_SCRIPT = Path(os.environ.get("PCAP_HUNTER_ACCEPTANCE_SCRIPT", DEFAULT_ACCEPTANCE))
PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
UNTRUSTED_EXPRESSION = re.compile(r"\$\{\{\s*(?:inputs\.|github\.event\.|github\.ref_name)")


def _workflow() -> dict:
    if not WORKFLOW.is_file():
        raise FileNotFoundError(f"release workflow is missing: {WORKFLOW}")
    # BaseLoader keeps the GitHub Actions "on" key a string (YAML 1.1 SafeLoader treats it as a boolean).
    return yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def _acceptance_script() -> str:
    if not ACCEPTANCE_SCRIPT.is_file():
        raise FileNotFoundError(f"shared acceptance script is missing: {ACCEPTANCE_SCRIPT}")
    return ACCEPTANCE_SCRIPT.read_text(encoding="utf-8")


def test_release_workflow_triggers_and_gates_publication() -> None:
    workflow = _workflow()
    assert workflow["on"]["push"]["tags"] == ["v*"]
    assert workflow["on"]["workflow_dispatch"]["inputs"]["tag"]["required"] == "true"
    assert '"$GITHUB_REF" != "refs/tags/$RELEASE_TAG"' in workflow["jobs"]["prepare"]["steps"][0]["run"]

    jobs = workflow["jobs"]
    assert jobs["publish"]["needs"] == "prepare"
    assert jobs["assemble"]["needs"] == ["prepare", "publish"]
    assert jobs["promote"]["needs"] == ["prepare", "assemble"]
    assert {row["arch"] for row in jobs["publish"]["strategy"]["matrix"]["include"]} == {"amd64", "arm64"}

    steps = jobs["publish"]["steps"]
    names = [step.get("name") for step in steps]
    assert names.index("Scan resolved runtime and generate SBOM") < names.index("Push tested image by digest")
    assert names.index("Require complete release evidence") < names.index("Push tested image by digest")
    for subcommand in (
        "worker-isolation",
        "verify-runtime",
        "native-controls",
        "trivy-scan",
        "require-evidence",
    ):
        assert any(f"scripts/ci_native_acceptance.sh {subcommand}" in step.get("run", "") for step in steps), subcommand

    acceptance = _acceptance_script()
    assert "worker_isolation.py" in acceptance
    assert "native_runtime.py" in acceptance
    assert "verify_runtime.py" in acceptance
    assert "--severity HIGH,CRITICAL --exit-code 1" in acceptance
    assert "--scanners secret --exit-code 1" in acceptance
    assert "--scanners misconfig" in acceptance
    assert any(
        "pcap-hunter-${{ matrix.arch }}-${{ steps.wolfi.outputs.toolchain }}"
        in step.get("with", {}).get("cache-from", "")
        for step in steps
    )
    # The digest push must not import the Actions cache. Main CI writes the same
    # scopes, and BuildKit keeps the newest record, so a remote import can publish
    # layers this release job did not test. The candidate is already in the local builder.
    push = next(step for step in steps if step.get("name") == "Push tested image by digest")
    assert "cache-from" not in push.get("with", {})
    assert "cache-to" not in push.get("with", {})


def test_release_workflow_uses_pinned_actions_and_scoped_permissions() -> None:
    workflow = _workflow()
    assert workflow["permissions"] == {"contents": "read"}

    for job_name, job in workflow["jobs"].items():
        permissions = job.get("permissions", {"contents": "read"})
        if job_name in {"publish", "assemble"}:
            assert permissions == {
                "contents": "read",
                "packages": "write",
                "id-token": "write",
                "attestations": "write",
            }
        elif job_name == "promote":
            assert permissions == {"contents": "read", "packages": "write"}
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
    assemble_steps = workflow["jobs"]["assemble"]["steps"]

    assert sum(step.get("uses", "").startswith("actions/attest@") for step in publish_steps) == 2
    assert any(step.get("with", {}).get("sbom-path") == ".ci-evidence/sbom.json" for step in publish_steps)
    assert any(step.get("with", {}).get("push-to-registry") == "true" for step in publish_steps)
    assert any(step.get("uses", "").startswith("actions/attest@") for step in assemble_steps)
    assert any("docker buildx imagetools create" in step.get("run", "") for step in assemble_steps)
    digest_upload = next(step for step in publish_steps if step.get("name") == "Upload platform digest")
    assert digest_upload["with"]["include-hidden-files"] == "true"


def test_index_is_verified_and_attested_before_any_release_tag() -> None:
    jobs = _workflow()["jobs"]
    assemble = jobs["assemble"]
    promote = jobs["promote"]
    assert assemble["needs"] == ["prepare", "publish"]
    assert promote["needs"] == ["prepare", "assemble"]

    names = [step.get("name") for step in assemble["steps"]]
    assert names.index("Create and verify staged multi-arch manifest") < names.index(
        "Attest multi-arch release provenance"
    )
    staged = next(
        step for step in assemble["steps"] if step.get("name") == "Create and verify staged multi-arch manifest"
    )
    assert "staging-" in staged["run"]
    assert '"$IMAGE:$TAG"' not in staged["run"]
    assert "--arg amd64" in staged["run"] and "--arg arm64" in staged["run"]
    assert any("docker buildx imagetools create" in step.get("run", "") for step in promote["steps"])


def test_alias_promotion_is_serialized_and_uses_current_published_tags() -> None:
    jobs = _workflow()["jobs"]
    promote = jobs["promote"]
    assert promote["concurrency"] == {
        "group": "pcap-hunter-ghcr-promotion",
        "queue": "max",
        "cancel-in-progress": "false",
    }
    assert "publish-minor" not in jobs["prepare"]["outputs"]
    assert "publish-latest" not in jobs["prepare"]["outputs"]

    names = [step.get("name") for step in promote["steps"]]
    assert names.index("Promote attested version tag") < names.index("Read published version tags")
    assert names.index("Read published version tags") < names.index("Decide current stable aliases")
    assert names.index("Decide current stable aliases") < names.index("Promote eligible aliases")
    published = next(step for step in promote["steps"] if step.get("name") == "Read published version tags")
    assert "gh api --paginate" in published["run"]
    assert "published-tags.txt" in published["run"]
    decision = next(step for step in promote["steps"] if step.get("name") == "Decide current stable aliases")
    assert "scripts/release_tagging.py" in decision["run"]


if __name__ == "__main__":
    for test in (
        test_release_workflow_triggers_and_gates_publication,
        test_release_workflow_uses_pinned_actions_and_scoped_permissions,
        test_release_workflow_attests_the_image_and_sbom,
        test_index_is_verified_and_attested_before_any_release_tag,
        test_alias_promotion_is_serialized_and_uses_current_published_tags,
    ):
        test()
