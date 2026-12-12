"""Structural guardrails for the fast/slow CI workflow split and shared acceptance script."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CI_WORKFLOW = REPO_ROOT / ".github/workflows/ci.yml"
DEFAULT_RELEASE_WORKFLOW = REPO_ROOT / ".github/workflows/release.yml"
DEFAULT_ACCEPTANCE_SCRIPT = REPO_ROOT / "scripts/ci_native_acceptance.sh"
PACKAGE_JSON = REPO_ROOT / "web/package.json"

CI_WORKFLOW = Path(os.environ.get("PCAP_HUNTER_CI_WORKFLOW", DEFAULT_CI_WORKFLOW))
RELEASE_WORKFLOW = Path(os.environ.get("PCAP_HUNTER_RELEASE_WORKFLOW", DEFAULT_RELEASE_WORKFLOW))
ACCEPTANCE_SCRIPT = Path(os.environ.get("PCAP_HUNTER_ACCEPTANCE_SCRIPT", DEFAULT_ACCEPTANCE_SCRIPT))

PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
UNTRUSTED_EXPRESSION = re.compile(r"\$\{\{\s*(?:inputs\.|github\.event\.|github\.ref_name|github\.head_ref)")
HEX_16 = re.compile(r"^[0-9a-f]{16}$")

FAST_REQUIRED_JOBS = {"quick", "python-fast"}
SLOW_NON_REQUIRED_JOBS = {"platform-test", "corpus-ratchet", "benchmark", "web-e2e"}
SHARED_ACCEPTANCE_SUBCOMMANDS = (
    "record-runner-identity",
    "run-test-image",
    "test-web-builder",
    "build-runtime-candidate",
    "worker-isolation",
    "verify-runtime",
    "native-controls",
    "trivy-scan",
    "require-evidence",
)
SLOW_EXCLUDED_PYTHON_TESTS = (
    "tests/test_chart_rendering.py",
    "tests/test_pdf_generator.py",
    "tests/test_pdf_integration.py",
    "tests/test_e2e_pipeline.py",
    "tests/test_corpus_detection.py",
    "tests/test_bench_harness.py",
)


def _load_yaml(path: Path) -> dict:
    if not path.is_file():
        raise FileNotFoundError(f"workflow is missing: {path}")
    # BaseLoader keeps GitHub Actions "on" and booleans predictable across YAML 1.1 parsers.
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def _needs_list(job: dict) -> list[str]:
    needs = job.get("needs", [])
    if isinstance(needs, str):
        return [needs]
    return list(needs)


def _job_run_text(job: dict) -> str:
    return "\n".join(step.get("run", "") for step in job.get("steps", []))


def test_ci_workflow_triggers_concurrency_and_hardening() -> None:
    workflow = _load_yaml(CI_WORKFLOW)

    assert workflow["on"]["push"]["branches"] == ["main"]
    assert workflow["on"]["pull_request"]["branches"] == ["main"]
    assert workflow["on"]["schedule"]
    assert "workflow_dispatch" in workflow["on"]

    concurrency = workflow["concurrency"]
    assert "schedule" in concurrency["group"]
    assert concurrency["cancel-in-progress"] == "true"

    assert workflow["permissions"] == {"contents": "read"}

    for job_name, job in workflow["jobs"].items():
        permissions = job.get("permissions", {"contents": "read"})
        assert permissions == {"contents": "read"}, f"{job_name} escalated permissions: {permissions}"

        timeout = int(job["timeout-minutes"])
        if job_name in FAST_REQUIRED_JOBS or job_name == "test":
            assert timeout <= 15, f"fast job {job_name} timeout too large: {timeout}"
        else:
            assert 5 <= timeout <= 90, f"slow job {job_name} timeout out of bounds: {timeout}"

        for step in job["steps"]:
            if ref := step.get("uses"):
                assert PINNED_ACTION.fullmatch(ref), f"{job_name} unpinned action: {ref}"
                if ref.startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") == "false", job_name
            if script := step.get("run"):
                assert not UNTRUSTED_EXPRESSION.search(script), f"{job_name} interpolates untrusted expression"


def test_required_test_gate_depends_only_on_fast_jobs() -> None:
    workflow = _load_yaml(CI_WORKFLOW)
    _assert_required_gate(workflow)

    for job_name in FAST_REQUIRED_JOBS:
        job = workflow["jobs"][job_name]
        run_text = _job_run_text(job)
        assert "docker build" not in run_text, f"fast job {job_name} must not build Docker images"
        assert "docker run" not in run_text, f"fast job {job_name} must not run Docker containers"
        assert not any(step.get("uses", "").startswith("docker/") for step in job["steps"]), (
            f"fast job {job_name} must not use docker/* actions"
        )


def test_quick_job_covers_lint_locks_workflows_docs_and_frontend() -> None:
    workflow = _load_yaml(CI_WORKFLOW)
    quick = workflow["jobs"]["quick"]
    assert int(quick["timeout-minutes"]) <= 10
    run_text = _job_run_text(quick)

    assert re.search(r'ruff"?\s+format\s+--check\s+\.', run_text)
    assert re.search(r'ruff"?\s+check\s+\.', run_text)
    assert "make lock-check" in run_text
    release_check = next(step for step in quick["steps"] if "tests/test_release_workflow.py" in step.get("run", ""))
    assert '"$RUNNER_TEMP/ruff-venv/bin/python" tests/test_release_workflow.py' in _executable_lines(
        release_check["run"]
    )
    _assert_normal_step(release_check)
    assert "tests/test_release_tagging.py" in run_text
    assert "tests/test_ci_workflow.py" in run_text
    assert "scripts/check_doc_links.py" in run_text
    assert "scripts/export_api_openapi.py --check-rendered" in run_text
    frontend = next(step for step in quick["steps"] if step.get("working-directory") == "web")
    _assert_normal_step(frontend)
    assert {"npm ci", "npm run build", "npm run test:ui", "npm run test:unit", "npm run typecheck:ui"} <= set(
        _executable_lines(frontend["run"])
    )
    typecheck = next(step for step in quick["steps"] if step.get("name") == "Pipeline and API type check")
    commands = _executable_lines(typecheck["run"])
    assert any("--require-hashes" in line and "mypy.lock" in line and "pip install" in line for line in commands)
    assert any("requirements-test.lock" in line and "mypy.lock" in line for line in commands)
    assert '"$RUNNER_TEMP/mypy-venv/bin/mypy" --python-executable "$python" app/pipeline app/api' in commands
    assert "grep -q '^mypy==' \"$RUNNER_TEMP/mypy.lock\"" in commands
    assert "tool run" not in typecheck["run"]

    # Node setup caches npm packages keyed to web/package-lock.json.
    node_step = next(
        (step for step in quick["steps"] if step.get("uses", "").startswith("actions/setup-node@")),
        None,
    )
    assert node_step is not None, "quick job should configure Node with npm cache"
    assert node_step["with"]["cache"] == "npm"
    assert node_step["with"]["cache-dependency-path"] == "web/package-lock.json"

    # Every `npm run <script>` referenced anywhere in ci.yml must exist in package.json.
    if PACKAGE_JSON.is_file():
        package_scripts = set(json.loads(PACKAGE_JSON.read_text(encoding="utf-8")).get("scripts", {}))
        all_ci_runs = "\n".join(_job_run_text(job) for job in workflow["jobs"].values())
        referenced = set(re.findall(r"\bnpm run ([A-Za-z0-9:_-]+)", all_ci_runs))
        assert referenced, "expected ci.yml to invoke npm scripts"
        missing = referenced - package_scripts
        assert not missing, f"ci.yml references npm scripts not in package.json: {sorted(missing)}"


def test_web_e2e_uses_the_ci_python_environment_and_runs_playwright() -> None:
    steps = _load_yaml(CI_WORKFLOW)["jobs"]["web-e2e"]["steps"]
    build = next(step for step in steps if "npm run build:web" in _executable_lines(step.get("run", "")))
    python = next(step for step in steps if '"$RUNNER_TEMP/e2e-venv/bin/python"' in step.get("run", ""))
    chromium = next(step for step in steps if step.get("run") == "npx playwright install --with-deps chromium")
    smoke = next(step for step in steps if step.get("run") == "npm run test:e2e")
    disable_docker = next(
        step for step in steps if "systemctl stop docker.socket docker.service" in step.get("run", "")
    )
    for step in (build, python, chromium, disable_docker, smoke):
        _assert_normal_step(step)
    assert all(step.get("working-directory") == "web" for step in (build, chromium, smoke))
    assert {"npm ci", "npm run build:web"} <= set(_executable_lines(build["run"]))
    assert '"$uv" venv --python 3.13 "$RUNNER_TEMP/e2e-venv"' in _executable_lines(python["run"])
    assert "--require-hashes -r requirements-test.lock" in python["run"]
    assert {"test ! -e /var/run/docker.sock", "test ! -L /var/run/docker.sock"} <= set(
        _executable_lines(disable_docker["run"])
    )
    assert smoke["env"]["PCAP_HUNTER_PYTHON"] == "${{ runner.temp }}/e2e-venv/bin/python"
    assert smoke["env"]["PCAP_HUNTER_CAPTURE_EXECUTION"] == "in-process"
    assert all(steps.index(step) < steps.index(smoke) for step in (build, python, chromium, disable_docker))


def test_python_fast_job_covers_contracts_and_fast_python_subset() -> None:
    workflow = _load_yaml(CI_WORKFLOW)
    python_fast = workflow["jobs"]["python-fast"]
    assert int(python_fast["timeout-minutes"]) <= 15

    py_step = next(
        (step for step in python_fast["steps"] if step.get("uses", "").startswith("actions/setup-python@")),
        None,
    )
    assert py_step is not None
    assert py_step["with"]["python-version"] == "3.13"

    cache_step = next(
        (step for step in python_fast["steps"] if step.get("uses", "").startswith("actions/cache@")),
        None,
    )
    assert cache_step is not None
    assert "hashFiles('requirements-test.lock', 'requirements-build.lock')" in cache_step["with"]["key"]

    run_text = _job_run_text(python_fast)
    assert "--require-hashes" in run_text
    assert "requirements-test.lock" in run_text

    for contract_test in (
        "tests/test_api_openapi.py",
        "tests/test_ui_openapi.py",
        "tests/test_blob_contracts.py",
        "tests/test_doc_links.py",
        "tests/test_layering.py",
    ):
        assert contract_test in run_text, f"python-fast missing contract test {contract_test}"

    for slow_test in SLOW_EXCLUDED_PYTHON_TESTS:
        assert f"--ignore={slow_test}" in run_text, f"python-fast should defer {slow_test} to the slow path"
        if (REPO_ROOT / "tests").is_dir():
            assert (REPO_ROOT / slow_test).is_file(), f"stale --ignore path in python-fast: {slow_test}"


def test_slow_path_preserves_native_matrix_corpus_and_benchmark() -> None:
    workflow = _load_yaml(CI_WORKFLOW)
    jobs = workflow["jobs"]

    # 1. Native multi-arch build + in-image suite + Zeek/TShark keyed layer caches
    platform = jobs["platform-test"]
    matrix_rows = platform["strategy"]["matrix"]["include"]
    assert {row["arch"] for row in matrix_rows} == {"amd64", "arm64"}
    assert {row["platform"] for row in matrix_rows} == {"linux/amd64", "linux/arm64"}
    assert platform["strategy"]["fail-fast"] == "false"

    steps = platform["steps"]
    assert any(
        "scripts/ci_native_acceptance.sh native-cache-keys" in step.get("run", "") and step.get("id") == "cache-keys"
        for step in steps
    )

    build_steps = [step for step in steps if step.get("uses", "").startswith("docker/build-push-action@")]
    by_target = {step["with"]["target"]: step["with"] for step in build_steps}
    assert {"zeek-builder", "wireshark-builder", "test"} <= set(by_target.keys())

    zeek_with = by_target["zeek-builder"]
    assert zeek_with["outputs"] == "type=cacheonly"
    assert "pcap-hunter-zeek-${{ matrix.arch }}-${{ steps.cache-keys.outputs.zeek }}" in zeek_with["cache-from"]
    assert "pcap-hunter-zeek-${{ matrix.arch }}-${{ steps.cache-keys.outputs.zeek }},mode=max" in zeek_with["cache-to"]
    assert "ZEEK_BUILD_JOBS=${{ steps.build-jobs.outputs.zeek }}" in zeek_with["build-args"]

    tshark_with = by_target["wireshark-builder"]
    assert tshark_with["outputs"] == "type=cacheonly"
    assert "pcap-hunter-tshark-${{ matrix.arch }}-${{ steps.cache-keys.outputs.tshark }}" in tshark_with["cache-from"]
    assert (
        "pcap-hunter-tshark-${{ matrix.arch }}-${{ steps.cache-keys.outputs.tshark }},mode=max"
        in tshark_with["cache-to"]
    )

    test_with = by_target["test"]
    assert "pcap-hunter-zeek-${{ matrix.arch }}-${{ steps.cache-keys.outputs.zeek }}" in test_with["cache-from"]
    assert "pcap-hunter-tshark-${{ matrix.arch }}-${{ steps.cache-keys.outputs.tshark }}" in test_with["cache-from"]
    assert "pcap-hunter-${{ matrix.arch }}-${{ steps.wolfi.outputs.toolchain }}" in test_with["cache-from"]
    assert "pcap-hunter-${{ matrix.arch }}-${{ steps.wolfi.outputs.toolchain }},mode=max" in test_with["cache-to"]

    evidence_upload = next(step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@"))
    assert evidence_upload["if"] == "always()"
    assert evidence_upload["with"]["name"] == "candidate-security-evidence-${{ matrix.arch }}"
    assert evidence_upload["with"]["include-hidden-files"] == "true"

    # 2. Corpus detection ratchet
    corpus = jobs["corpus-ratchet"]
    corpus_run = _job_run_text(corpus)
    assert "tests/test_corpus_detection.py" in corpus_run
    assert "scripts/corpus_report.py" in corpus_run
    assert "--require-hashes" in corpus_run

    # 3. Benchmark harness (reuses warm amd64 cache after platform-test; never overwrites cache)
    bench = jobs["benchmark"]
    assert _needs_list(bench) == ["platform-test"]
    bench_build = next(
        step["with"] for step in bench["steps"] if step.get("uses", "").startswith("docker/build-push-action@")
    )
    assert bench_build["target"] == "test"
    assert "cache-to" not in bench_build
    assert "pcap-hunter-zeek-amd64-${{ steps.cache-keys.outputs.zeek }}" in bench_build["cache-from"]
    assert "pcap-hunter-tshark-amd64-${{ steps.cache-keys.outputs.tshark }}" in bench_build["cache-from"]
    assert "pcap-hunter-amd64-${{ steps.wolfi.outputs.toolchain }}" in bench_build["cache-from"]

    bench_run = _job_run_text(bench)
    assert "--network none" in bench_run
    assert "tests/test_bench_harness.py" in bench_run
    assert "scripts/bench_pipeline.py" in bench_run


def test_ci_and_release_share_native_acceptance_script_without_inline_duplication() -> None:
    assert ACCEPTANCE_SCRIPT.is_file(), f"missing shared acceptance script: {ACCEPTANCE_SCRIPT}"
    if os.name == "posix":
        assert os.access(ACCEPTANCE_SCRIPT, os.X_OK), f"{ACCEPTANCE_SCRIPT} must be executable"

    script_text = ACCEPTANCE_SCRIPT.read_text(encoding="utf-8")
    assert script_text.startswith("#!/bin/sh\n"), "shared acceptance script must use POSIX /bin/sh"
    subprocess.run(["sh", "-n", str(ACCEPTANCE_SCRIPT)], check=True, capture_output=True, text=True)

    # All security and acceptance controls live once in scripts/ci_native_acceptance.sh.
    normalized_script = re.sub(r"\s*\\\n\s*", " ", script_text)
    for required_token in (
        "tests/acceptance/worker_isolation.py",
        "/usr/share/pcap-hunter/verify_runtime.py",
        "tests/acceptance/native_runtime.py",
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "no-new-privileges:true",
        "aquasec/trivy:0.76.1@sha256:",
        "--scanners vuln --severity HIGH,CRITICAL --exit-code 1",
        "--scanners secret --exit-code 1",
        "--scanners misconfig --image-config-scanners misconfig --severity HIGH,CRITICAL --exit-code 1",
        "CycloneDX",
        "16777216",
    ):
        assert required_token in normalized_script, f"missing control in {ACCEPTANCE_SCRIPT}: {required_token}"

    ci_run = _job_run_text(_load_yaml(CI_WORKFLOW)["jobs"]["platform-test"])
    release_run = _job_run_text(_load_yaml(RELEASE_WORKFLOW)["jobs"]["publish"])

    for label, run_text in (("ci.yml:platform-test", ci_run), ("release.yml:publish", release_run)):
        for subcommand in SHARED_ACCEPTANCE_SUBCOMMANDS:
            assert f"scripts/ci_native_acceptance.sh {subcommand}" in run_text, (
                f"{label} must delegate {subcommand} to scripts/ci_native_acceptance.sh"
            )
        for inline_duplicate in (
            "worker_isolation.py",
            "verify_runtime.py",
            "native_runtime.py",
            "aquasec/trivy:",
        ):
            assert inline_duplicate not in run_text, (
                f"{label} still duplicates {inline_duplicate} inline instead of using scripts/ci_native_acceptance.sh"
            )


def _run_cache_keys(
    dockerfile: Path,
    components: Path,
    *,
    arch: str = "amd64",
    zeek_jobs: str = "4",
    toolchain: str = "a" * 64,
    context: Path | None = None,
) -> dict[str, str]:
    with tempfile.TemporaryDirectory() as out_dir:
        out_file = Path(out_dir) / "github_output.txt"
        env = {
            **os.environ,
            "ARCH": arch,
            "ZEEK_BUILD_JOBS": zeek_jobs,
            "WOLFI_TOOLCHAIN_ID": toolchain,
            "DOCKERFILE_PATH": str(dockerfile),
            "NATIVE_COMPONENTS_PATH": str(components),
            "GITHUB_OUTPUT": str(out_file),
        }
        if context is not None:
            env["NATIVE_CONTEXT"] = str(context)
        subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "native-cache-keys"],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        parsed = {}
        for line in out_file.read_text(encoding="utf-8").splitlines():
            key, value = line.split("=", 1)
            parsed[key] = value
        return parsed


def _web_builder_docker_args() -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        docker = Path(tmp) / "docker"
        docker.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
        docker.chmod(0o755)
        completed = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "test-web-builder"],
            check=True,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}",
                "PLATFORM": "linux/amd64",
                "GITHUB_WORKSPACE": str(REPO_ROOT),
            },
        )
    return completed.stdout.splitlines()


def test_native_web_builder_supplies_the_playwright_runner_inputs() -> None:
    args = _web_builder_docker_args()
    frontend = REPO_ROOT / "web"
    assert f"{frontend}/e2e:/tmp/workbench-e2e:ro" in args
    assert f"{frontend}/playwright.config.mjs:/web/playwright.config.mjs:ro" in args
    assert f"{frontend}/tests-unit:/web/tests-unit:ro" in args
    assert f"{REPO_ROOT}/docs/api/ui-openapi.json:/docs/api/ui-openapi.json:ro" in args
    assert "cp -R /tmp/workbench-e2e/. e2e/" in args[-1].split(" && ")
    assert "npm run test:ui" in args[-1].split(" && ")


_NODE_TEST_PATH_REFERENCES = (
    # new URL("../x", import.meta.url)
    re.compile(r'new URL\(\s*"([^"]+)"\s*,\s*import\.meta\.url\s*\)'),
    # static and dynamic relative imports
    re.compile(r'(?:\bfrom|\bimport\()\s*"(\.\.?/[^"]+)"'),
)
# path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../x") and
# join(dirname(fileURLToPath(import.meta.url)), "..", "..", "x", "y")
_NODE_TEST_JOINED_PATH = re.compile(r'fileURLToPath\(import\.meta\.url\)\)((?:\s*,\s*"[^"]*")+)')


def _node_test_path_references(source: Path) -> set[Path]:
    text = source.read_text(encoding="utf-8")
    found = set()
    for pattern in _NODE_TEST_PATH_REFERENCES:
        for match in pattern.finditer(text):
            found.add((source.parent / match.group(1)).resolve())
    for match in _NODE_TEST_JOINED_PATH.finditer(text):
        found.add(source.parent.joinpath(*re.findall(r'"([^"]*)"', match.group(1))).resolve())
    return found


def _web_builder_image_paths() -> set[str]:
    """Container paths under /web that the web-builder stage copies in or generates."""
    lines = _logical_dockerfile_lines((REPO_ROOT / "Dockerfile").read_text(encoding="utf-8"))
    start = next(i for i, line in enumerate(lines) if line.startswith("FROM ") and line.endswith(" AS web-builder"))
    paths = {"/web/node_modules", "/web/dist"}
    for line in lines[start + 1 :]:
        if line.startswith("FROM "):
            break
        if line.startswith("COPY "):
            for source in line.split()[1:-1]:
                assert source.startswith("web/"), line
                paths.add("/web/" + source.removeprefix("web/").rstrip("/"))
    return paths


def test_native_web_builder_mounts_every_file_the_node_tests_read() -> None:
    frontend = REPO_ROOT / "web"
    if not (frontend / "tests").is_dir():
        # The test image is built without web/tests (.dockerignore), so there is nothing to scan
        # there; python-fast runs this guard on the checkout. A checkout must never skip it.
        assert not (REPO_ROOT / ".git").exists(), "web/tests is missing from the checkout"
        ignored = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        assert "web/tests/" in ignored, "web/tests is missing but the image build does not exclude it"
        import pytest

        pytest.skip("web/tests is not in the test image (.dockerignore); python-fast runs this guard on the checkout")
    args = _web_builder_docker_args()
    mounts = {}
    for flag, value in zip(args, args[1:], strict=False):
        if flag == "-v":
            source, target, mode = value.rsplit(":", 2)
            assert mode == "ro", value
            mounts[target] = Path(source)
    command = args[-1].split(" && ")
    assert "cp -R /tmp/workbench-e2e/. e2e/" in command
    # The runner copies the read-only e2e mount to /web/e2e, a writable tree.
    provided = {"/web/e2e": mounts["/tmp/workbench-e2e"]}
    provided.update({target: source for target, source in mounts.items() if not target.startswith("/tmp/")})
    image = _web_builder_image_paths()
    referenced = set()
    for source in sorted((frontend / "tests").rglob("*.mjs")):
        referenced |= _node_test_path_references(source)
    # The scan must see the reads that once went unmounted, or it proves nothing.
    assert frontend / "tests-unit/fixtures/saved-evidence-parts.json.gz" in referenced
    assert REPO_ROOT / "docs/api/ui-openapi.json" in referenced
    missing = []
    for path in sorted(referenced):
        if path == frontend:
            continue  # the WORKDIR itself
        relative = path.relative_to(REPO_ROOT).as_posix()
        container = "/" + relative  # repo web/ is /web, and the repo root is /
        if any(container == root or container.startswith(root + "/") for root in image):
            continue
        # A mount covers the path only if the file it serves there is this one.
        if not any(
            (container == target or container.startswith(target + "/"))
            and source.joinpath(container.removeprefix(target).lstrip("/")) == path
            for target, source in provided.items()
        ):
            missing.append(container)
    assert missing == [], f"web/tests reads paths the web-builder container lacks: {missing}"


def test_native_cache_keys_reject_json_form_copy_before_publishing() -> None:
    original = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    source = "docker/verify_wolfi_toolchain.sh"
    destination = "/wolfi-build/verify_wolfi_toolchain.sh"
    with tempfile.TemporaryDirectory() as tmp:
        dockerfile = Path(tmp) / "Dockerfile"
        output = Path(tmp) / "github-output"
        for prefix in ("COPY", "copy --chmod=755"):
            mutated = original.replace(f"COPY {source} {destination}", f'{prefix} ["{source}", "{destination}"]', 1)
            assert mutated != original
            dockerfile.write_text(mutated, encoding="utf-8")
            completed = subprocess.run(
                ["sh", str(ACCEPTANCE_SCRIPT), "native-cache-keys"],
                check=False,
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "ARCH": "amd64",
                    "ZEEK_BUILD_JOBS": "4",
                    "WOLFI_TOOLCHAIN_ID": _TOOLCHAIN_A,
                    "DOCKERFILE_PATH": str(dockerfile),
                    "NATIVE_COMPONENTS_PATH": str(REPO_ROOT / "docker/native-components.json"),
                    "NATIVE_CONTEXT": str(REPO_ROOT),
                    "GITHUB_OUTPUT": str(output),
                },
            )
            assert completed.returncode != 0
            assert "JSON-form COPY/ADD is unsupported" in completed.stderr
            assert completed.stdout == ""
            assert not output.exists()


def _write_wolfi_snapshot_inputs(docker_dir: Path) -> None:
    """Context files hashed with the native stages besides the toolchain verifier."""
    docker_dir.mkdir(parents=True, exist_ok=True)
    (docker_dir / "fetch_wolfi_snapshot.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    packages = docker_dir / "wolfi-packages"
    packages.mkdir(exist_ok=True)
    (packages / "bootstrap.txt").write_text("busybox\n", encoding="utf-8")


def test_native_cache_key_invalidates_on_any_binary_input_change() -> None:
    dockerfile_src = REPO_ROOT / "Dockerfile"
    components_src = REPO_ROOT / "docker/native-components.json"
    if not dockerfile_src.is_file() or not components_src.is_file():
        raise FileNotFoundError("Dockerfile and docker/native-components.json are required")

    original_dockerfile = dockerfile_src.read_text(encoding="utf-8")
    original_components = components_src.read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        dockerfile = root / "Dockerfile"
        components = root / "native-components.json"
        dockerfile.write_text(original_dockerfile, encoding="utf-8")
        components.write_text(original_components, encoding="utf-8")
        script_dir = root / "docker"
        script_dir.mkdir()
        (script_dir / "verify_wolfi_toolchain.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        _write_wolfi_snapshot_inputs(script_dir)

        base = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")
        assert set(base.keys()) == {"zeek", "tshark"}
        assert HEX_16.fullmatch(base["zeek"])
        assert HEX_16.fullmatch(base["tshark"])
        assert base == _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")

        # Arch change invalidates both keys.
        arm64 = _run_cache_keys(dockerfile, components, arch="arm64", zeek_jobs="4")
        assert arm64["zeek"] != base["zeek"]
        assert arm64["tshark"] != base["tshark"]

        # ZEEK_BUILD_JOBS change invalidates zeek only (matches Dockerfile ARG ZEEK_BUILD_JOBS).
        more_jobs = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="8")
        assert more_jobs["zeek"] != base["zeek"]
        assert more_jobs["tshark"] == base["tshark"]

        # Native components manifest edit invalidates both keys.
        components.write_text(original_components.replace("9.0.1", "9.0.2"), encoding="utf-8")
        manifest_bump = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")
        assert manifest_bump["zeek"] != base["zeek"]
        assert manifest_bump["tshark"] != base["tshark"]
        components.write_text(original_components, encoding="utf-8")

        # Base toolchain change (captured package list) invalidates both keys.
        package_list = script_dir / "wolfi-packages" / "bootstrap.txt"
        package_list.write_text("busybox\nccache\n", encoding="utf-8")
        base_change = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")
        assert base_change["zeek"] != base["zeek"]
        assert base_change["tshark"] != base["tshark"]
        package_list.write_text("busybox\n", encoding="utf-8")

        # Zeek stage edit invalidates zeek only.
        dockerfile.write_text(
            original_dockerfile.replace("-DINSTALL_ZKG=OFF", "-DINSTALL_ZKG=OFF -DEXTRA=1", 1),
            encoding="utf-8",
        )
        zeek_change = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")
        assert zeek_change["zeek"] != base["zeek"]
        assert zeek_change["tshark"] == base["tshark"]

        # Wireshark stage edit invalidates tshark only.
        dockerfile.write_text(
            original_dockerfile.replace("-DBUILD_tshark=ON", "-DBUILD_tshark=ON -DEXTRA=1", 1),
            encoding="utf-8",
        )
        tshark_change = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")
        assert tshark_change["zeek"] == base["zeek"]
        assert tshark_change["tshark"] != base["tshark"]

        # Downstream runtime/test/browser edits do NOT bust Zeek or TShark caches.
        dockerfile.write_text(original_dockerfile + "\n# downstream runtime comment\n", encoding="utf-8")
        downstream = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")
        assert downstream == base

        # Fail closed: if a stage marker is renamed/missing, fall back to hashing the whole Dockerfile.
        renamed = original_dockerfile.replace("AS python-builder", "AS py-stage", 1)
        dockerfile.write_text(renamed, encoding="utf-8")
        fallback_a = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")
        dockerfile.write_text(renamed + "\n# tail edit\n", encoding="utf-8")
        fallback_b = _run_cache_keys(dockerfile, components, arch="amd64", zeek_jobs="4")
        assert fallback_a["zeek"] != fallback_b["zeek"]
        assert fallback_a["tshark"] != fallback_b["tshark"]


def test_acceptance_script_require_evidence_enforces_complete_cyclonedx_bundle() -> None:
    required_files = (
        "runner.txt",
        "tested-commit.txt",
        "runtime-image.txt",
        "native-runtime.json",
        "native-controls.json",
        "runtime-scan.json",
        "sbom.json",
        "native-components.json",
    )
    with tempfile.TemporaryDirectory() as tmp:
        evidence = Path(tmp) / "evidence"
        evidence.mkdir()
        for name in required_files:
            content = '{"bomFormat": "CycloneDX"}\n' if name == "sbom.json" else "ok\n"
            (evidence / name).write_text(content, encoding="utf-8")

        # The placeholder native-runtime.json is not the verifier's JSON, so leave out the job pin.
        env = {key: value for key, value in os.environ.items() if key != "WOLFI_TOOLCHAIN_ID"}
        env["EVIDENCE_DIR"] = str(evidence)
        ok = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "require-evidence"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert ok.returncode == 0, ok.stderr

        # Missing any single evidence file must fail.
        (evidence / "native-controls.json").unlink()
        missing = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "require-evidence"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert missing.returncode != 0
        (evidence / "native-controls.json").write_text("ok\n", encoding="utf-8")

        # Non-CycloneDX SBOM must fail.
        (evidence / "sbom.json").write_text('{"bomFormat": "SPDX"}\n', encoding="utf-8")
        bad_sbom = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "require-evidence"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert bad_sbom.returncode != 0

        # Unknown subcommand must fail closed.
        unknown = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "unknown-subcommand"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert unknown.returncode != 0


_TOOLCHAIN_A = "a" * 64
_TOOLCHAIN_B = "b" * 64


def _executable_lines(text: str) -> list[str]:
    """Return shell lines that actually run, dropping blanks and comments."""
    lines = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(stripped)
    return lines


def _assert_normal_step(step: dict) -> None:
    label = step.get("name", step.get("run"))
    assert "if" not in step, f"{label} must run on success"
    assert step.get("continue-on-error", "false") == "false", f"{label} must propagate failure"


def _assert_acceptance_steps(job: dict, label: str) -> None:
    expected = [f"sh scripts/ci_native_acceptance.sh {cmd}" for cmd in SHARED_ACCEPTANCE_SUBCOMMANDS]
    found = []
    for step in job["steps"]:
        lines = _executable_lines(step.get("run", ""))
        if any(line in expected for line in lines):
            _assert_normal_step(step)
            assert len(lines) == 1, f"{label} acceptance command must be the only command in its step"
            found.extend(lines)
    assert found == expected, (
        f"{label} acceptance steps must be executable commands in order, not comments or surrounding text"
    )


def _transitive_needs(jobs: dict, root: str) -> set[str]:
    seen: set[str] = set()
    stack = list(_needs_list(jobs[root]))
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        if name not in jobs:
            raise AssertionError(f"{root} needs missing job {name}")
        seen.add(name)
        stack.extend(_needs_list(jobs[name]))
    return seen


def _assert_acyclic(jobs: dict) -> None:
    color: dict[str, str] = {}

    def walk(name: str) -> None:
        state = color.get(name, "white")
        if state == "gray":
            raise AssertionError(f"dependency cycle involving {name}")
        if state == "black":
            return
        if name not in jobs:
            raise AssertionError(f"needs missing job {name}")
        color[name] = "gray"
        for dep in _needs_list(jobs[name]):
            walk(dep)
        color[name] = "black"

    for name in jobs:
        walk(name)


def _assert_required_gate(workflow: dict) -> None:
    """Reject cycles, disabled jobs, a renamed check, and partial success comparisons."""
    jobs = workflow["jobs"]
    assert "test" in jobs
    # The branch-protection check name is the job id unless `name:` overrides it.
    assert jobs["test"].get("name", "test") == "test"
    expected_jobs = FAST_REQUIRED_JOBS | SLOW_NON_REQUIRED_JOBS | {"test"}
    assert set(jobs) == expected_jobs
    _assert_acyclic(jobs)

    test_job = jobs["test"]
    assert set(_needs_list(test_job)) == FAST_REQUIRED_JOBS
    assert _transitive_needs(jobs, "test") == FAST_REQUIRED_JOBS
    assert test_job.get("if") == "always()"

    for job_name, job in jobs.items():
        if job_name != "test":
            assert "if" not in job, f"{job_name} condition would skip the job: {job.get('if')}"
        assert job.get("continue-on-error", "false") == "false", f"{job_name} must propagate failure"

    for job_name in FAST_REQUIRED_JOBS:
        assert _transitive_needs(jobs, job_name).isdisjoint(SLOW_NON_REQUIRED_JOBS | {"test"})

    (gate,) = test_job["steps"]
    _assert_normal_step(gate)
    assert gate.get("shell") == "bash", "gate must use GitHub Actions' fail-fast Bash shell"
    env = gate.get("env", {})
    assert len(env) == len(FAST_REQUIRED_JOBS)
    assert set(env.values()) == {f"${{{{ needs.{job}.result }}}}" for job in FAST_REQUIRED_JOBS}
    checks = {f'test "${name}" = success' for name in env}
    commands = " ".join(_executable_lines(gate.get("run", ""))).split(" && ")
    assert len(commands) == len(checks) and set(commands) == checks, "gate must require success from each fast job"


def _logical_dockerfile_lines(text: str) -> list[str]:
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


def _cache_scopes(value: str) -> list[str]:
    scopes = []
    for line in value.splitlines():
        stripped = line.strip().rstrip(",")
        if "scope=" not in stripped:
            continue
        scopes.append(stripped.split("scope=", 1)[1].split(",", 1)[0])
    return scopes


def _run_resolve(apkindex: Path, *, arch: str = "amd64") -> dict[str, str]:
    with tempfile.TemporaryDirectory() as out_dir:
        out_file = Path(out_dir) / "github_output.txt"
        env = {
            **os.environ,
            "ARCH": arch,
            "WOLFI_APKINDEX_FILE": str(apkindex),
            "GITHUB_OUTPUT": str(out_file),
        }
        completed = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "resolve-wolfi-toolchain"],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )
        assert completed.returncode == 0, completed.stderr
        parsed = {}
        for line in out_file.read_text(encoding="utf-8").splitlines():
            key, value = line.split("=", 1)
            parsed[key] = value
        return parsed


def test_dockerfile_native_package_installs_are_bound_to_the_toolchain_snapshot() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "id=pcap-zeek-9.0.1-${TARGETARCH}-${WOLFI_TOOLCHAIN_ID}" in dockerfile
    apk_runs = [
        line
        for line in _logical_dockerfile_lines(dockerfile)
        if line.startswith("RUN ") and re.search(r"\bapk\b", line)
    ]
    assert apk_runs, "Dockerfile should install Wolfi packages"
    for run in apk_runs:
        before, _, after = run.rpartition(" add ")
        assert 'verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"' in before
        assert 'verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"' in after
        assert "--no-network" in run

    bootstrap = dockerfile.split(" AS os-bootstrap\n", 1)[1].split("\nFROM ", 1)[0]
    assert "fetch_wolfi_snapshot.sh fetch" in bootstrap
    assert "--network=none" not in bootstrap
    # Later package installs mount the captured snapshot and cannot reach the live index.
    for target in ("native-base", "python-builder", "runtime-base", "native-runtime", "runtime", "test"):
        stage = dockerfile.split(f" AS {target}\n", 1)[1].split("\nFROM ", 1)[0]
        assert "--network=none" in stage, target
        assert "source=/wolfi-snapshot" in stage, target

    # The native compiler image and the shipped runtime each print their actual package versions.
    for target in ("native-base", "runtime"):
        stage = dockerfile.split(f" AS {target}\n", 1)[1].split("\nFROM ", 1)[0]
        run = next(line for line in _logical_dockerfile_lines(stage) if "apk add --no-cache" in line)
        assert run.rindex("apk list --installed") > run.rindex("verify_wolfi_toolchain.sh")


def test_native_builds_import_only_toolchain_scoped_caches() -> None:
    workflow = _load_yaml(CI_WORKFLOW)
    release = _load_yaml(RELEASE_WORKFLOW)
    toolchain_scope = "pcap-hunter-${{ matrix.arch }}-${{ steps.wolfi.outputs.toolchain }}"
    bare_scopes = {
        "pcap-hunter-${{ matrix.arch }}",
        "pcap-hunter-amd64",
        "pcap-hunter-arm64",
    }

    for label, job, broad_scope in (
        ("ci platform-test", workflow["jobs"]["platform-test"], toolchain_scope),
        ("ci benchmark", workflow["jobs"]["benchmark"], "pcap-hunter-amd64-${{ steps.wolfi.outputs.toolchain }}"),
        ("release publish", release["jobs"]["publish"], toolchain_scope),
    ):
        assert any(
            line == "sh scripts/ci_native_acceptance.sh resolve-wolfi-toolchain"
            for step in job["steps"]
            for line in _executable_lines(step.get("run", ""))
        ), label
        builds = [step for step in job["steps"] if step.get("uses", "").startswith("docker/build-push-action@")]
        assert builds, label
        job_scopes = []
        for step in builds:
            build_args = step["with"].get("build-args", "")
            assert "WOLFI_TOOLCHAIN_ID=${{ steps.wolfi.outputs.toolchain }}" in build_args, label
            assert "WOLFI_APK_ARCH=${{ steps.wolfi.outputs.apk_arch }}" in build_args, label
            assert "unpinned" not in build_args
            if step.get("name") == "Push tested image by digest":
                # Same race as tests/test_release_workflow.py: this step must solve
                # from the builder's local records, not a newer main-CI cache import.
                assert "cache-from" not in step["with"], label
                assert "cache-to" not in step["with"], label
                continue
            scopes = []
            for key in ("cache-from", "cache-to"):
                if key in step["with"]:
                    scopes.extend(_cache_scopes(step["with"][key]))
            assert scopes, label
            assert bare_scopes.isdisjoint(scopes), (label, scopes)
            job_scopes.extend(scopes)
        assert broad_scope in job_scopes, (label, job_scopes)
        if label != "ci benchmark":
            candidate = next(step for step in job["steps"] if "build-runtime-candidate" in step.get("run", ""))
            assert candidate["env"]["WOLFI_TOOLCHAIN_ID"] == "${{ steps.wolfi.outputs.toolchain }}"
            assert candidate["env"]["WOLFI_APK_ARCH"] == "${{ steps.wolfi.outputs.apk_arch }}"
    script = ACCEPTANCE_SCRIPT.read_text(encoding="utf-8")
    assert '--build-arg "WOLFI_TOOLCHAIN_ID=$WOLFI_TOOLCHAIN_ID"' in script
    assert '--build-arg "WOLFI_APK_ARCH=$WOLFI_APK_ARCH"' in script


def test_resolve_wolfi_toolchain_hashes_the_snapshot_as_a_standalone_digest() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        index = Path(tmp) / "APKINDEX.tar.gz"
        index.write_bytes(b"wolfi-index-v1")
        digest = hashlib.sha256(b"wolfi-index-v1").hexdigest()
        amd64 = _run_resolve(index, arch="amd64")
        assert amd64["toolchain"] == digest
        assert amd64["apk_arch"] == "x86_64"
        arm64 = _run_resolve(index, arch="arm64")
        assert arm64["apk_arch"] == "aarch64"
        assert arm64["toolchain"] == digest

        index.write_bytes(b"wolfi-index-v2")
        changed = _run_resolve(index, arch="amd64")
        assert changed["toolchain"] == hashlib.sha256(b"wolfi-index-v2").hexdigest()
        assert changed["toolchain"] != digest


def test_native_cache_keys_follow_toolchain_snapshot_and_copied_inputs() -> None:
    dockerfile_src = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    components_src = (REPO_ROOT / "docker" / "native-components.json").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        dockerfile = root / "Dockerfile"
        dockerfile.write_text(dockerfile_src, encoding="utf-8")
        docker_dir = root / "docker"
        docker_dir.mkdir()
        components = docker_dir / "native-components.json"
        components.write_text(components_src, encoding="utf-8")
        script = docker_dir / "verify_wolfi_toolchain.sh"
        script.write_text("#!/bin/sh\necho base\n", encoding="utf-8")
        _write_wolfi_snapshot_inputs(docker_dir)

        base = _run_cache_keys(dockerfile, components, toolchain=_TOOLCHAIN_A, context=root)
        assert base == _run_cache_keys(dockerfile, components, toolchain=_TOOLCHAIN_A, context=root)
        other = _run_cache_keys(dockerfile, components, toolchain=_TOOLCHAIN_B, context=root)
        assert other["zeek"] != base["zeek"]
        assert other["tshark"] != base["tshark"]

        script.write_text("#!/bin/sh\necho changed\n", encoding="utf-8")
        script_change = _run_cache_keys(dockerfile, components, toolchain=_TOOLCHAIN_A, context=root)
        assert script_change["zeek"] != base["zeek"]
        assert script_change["tshark"] != base["tshark"]
        script.write_text("#!/bin/sh\necho base\n", encoding="utf-8")

        zeek_patch = dockerfile_src.replace(
            "FROM native-base AS zeek-builder\n",
            "FROM native-base AS zeek-builder\nCOPY docker/zeek.patch /tmp/zeek.patch\n",
            1,
        )
        dockerfile.write_text(zeek_patch, encoding="utf-8")
        missing = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "native-cache-keys"],
            check=False,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "ARCH": "amd64",
                "ZEEK_BUILD_JOBS": "4",
                "WOLFI_TOOLCHAIN_ID": _TOOLCHAIN_A,
                "DOCKERFILE_PATH": str(dockerfile),
                "NATIVE_COMPONENTS_PATH": str(components),
                "NATIVE_CONTEXT": str(root),
            },
        )
        assert missing.returncode != 0, missing.stdout

        patch = docker_dir / "zeek.patch"
        patch.write_text("patch-v1\n", encoding="utf-8")
        with_patch = _run_cache_keys(dockerfile, components, toolchain=_TOOLCHAIN_A, context=root)
        patch.write_text("patch-v2\n", encoding="utf-8")
        changed_patch = _run_cache_keys(dockerfile, components, toolchain=_TOOLCHAIN_A, context=root)
        assert changed_patch["zeek"] != with_patch["zeek"]
        assert changed_patch["tshark"] == with_patch["tshark"]


def test_native_cache_keys_fail_when_the_hash_utility_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "sha256sum"
        # Let the first digest succeed and the second fail after writing output.
        # Neither key may be published unless the complete pair is valid.
        stub.write_text(
            "#!/bin/sh\n"
            f'printf "{_TOOLCHAIN_A}  %s\\n" "$1"\n'
            'if [ -f "$HASH_ATTEMPT" ]; then exit 42; fi\n'
            'touch "$HASH_ATTEMPT"\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)
        dockerfile = root / "Dockerfile"
        dockerfile.write_text((REPO_ROOT / "Dockerfile").read_text(encoding="utf-8"), encoding="utf-8")
        docker_dir = root / "docker"
        docker_dir.mkdir()
        components = docker_dir / "native-components.json"
        components.write_text(
            (REPO_ROOT / "docker" / "native-components.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (docker_dir / "verify_wolfi_toolchain.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        _write_wolfi_snapshot_inputs(docker_dir)
        out_file = root / "github_output.txt"
        out_file.write_text("", encoding="utf-8")
        completed = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "native-cache-keys"],
            check=False,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "HASH_ATTEMPT": str(root / "first-digest"),
                "ARCH": "amd64",
                "ZEEK_BUILD_JOBS": "4",
                "WOLFI_TOOLCHAIN_ID": _TOOLCHAIN_A,
                "DOCKERFILE_PATH": str(dockerfile),
                "NATIVE_COMPONENTS_PATH": str(components),
                "NATIVE_CONTEXT": str(root),
                "GITHUB_OUTPUT": str(out_file),
            },
        )
        assert (root / "first-digest").is_file()
        assert completed.returncode == 42, completed.stderr
        assert completed.stdout == ""
        assert out_file.read_text(encoding="utf-8") == ""


def test_require_evidence_fails_explicitly_when_the_size_utility_fails() -> None:
    required_files = (
        "runner.txt",
        "tested-commit.txt",
        "runtime-image.txt",
        "native-runtime.json",
        "native-controls.json",
        "runtime-scan.json",
        "sbom.json",
        "native-components.json",
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        evidence = root / "evidence"
        evidence.mkdir()
        for name in required_files:
            content = '{"bomFormat": "CycloneDX"}\n' if name == "sbom.json" else "ok\n"
            (evidence / name).write_text(content, encoding="utf-8")
        bin_dir = root / "bin"
        bin_dir.mkdir()
        wc = bin_dir / "wc"
        wc.write_text("#!/bin/sh\nexit 42\n", encoding="utf-8")
        wc.chmod(0o755)
        completed = subprocess.run(
            ["sh", str(ACCEPTANCE_SCRIPT), "require-evidence"],
            check=False,
            capture_output=True,
            text=True,
            env={
                **{key: value for key, value in os.environ.items() if key != "WOLFI_TOOLCHAIN_ID"},
                "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "EVIDENCE_DIR": str(evidence),
            },
        )
        assert completed.returncode == 42, completed.stderr
        assert "failed to measure SBOM size" in completed.stderr


def test_gate_checker_rejects_cycles_masked_jobs_and_partial_success_checks() -> None:
    workflow = _load_yaml(CI_WORKFLOW)
    _assert_required_gate(workflow)

    def rejected(mutate) -> None:
        mutated = json.loads(json.dumps(workflow))
        mutate(mutated)
        try:
            _assert_required_gate(mutated)
        except AssertionError:
            return
        raise AssertionError("gate checker accepted a broken workflow")

    def depend_on_platform(mutated: dict) -> None:
        mutated["jobs"]["python-fast"]["needs"] = ["platform-test"]

    def cycle_through_test(mutated: dict) -> None:
        mutated["jobs"]["quick"]["needs"] = ["test"]

    def disable_corpus(mutated: dict) -> None:
        mutated["jobs"]["corpus-ratchet"]["if"] = "${{ false }}"

    def rename_check(mutated: dict) -> None:
        mutated["jobs"]["test"]["name"] = "fast-gate"

    def drop_python_comparison(mutated: dict) -> None:
        step = mutated["jobs"]["test"]["steps"][0]
        step["run"] = "\n".join(line for line in step["run"].splitlines() if "PYTHON_FAST_RESULT" not in line)

    def skip_gate_step(mutated: dict) -> None:
        mutated["jobs"]["test"]["steps"][0]["if"] = "${{ false }}"

    def mask_fast_failure(mutated: dict) -> None:
        mutated["jobs"]["python-fast"]["continue-on-error"] = "${{ true }}"

    def disable_shell_fail_fast(mutated: dict) -> None:
        mutated["jobs"]["test"]["steps"][0]["shell"] = "bash {0}"

    rejected(depend_on_platform)
    rejected(cycle_through_test)
    rejected(disable_corpus)
    rejected(rename_check)
    rejected(drop_python_comparison)
    rejected(skip_gate_step)
    rejected(mask_fast_failure)
    rejected(disable_shell_fail_fast)


def test_acceptance_steps_are_executable_commands_in_order() -> None:
    ci_platform = _load_yaml(CI_WORKFLOW)["jobs"]["platform-test"]
    release_publish = _load_yaml(RELEASE_WORKFLOW)["jobs"]["publish"]
    _assert_acceptance_steps(ci_platform, "ci.yml:platform-test")
    _assert_acceptance_steps(release_publish, "release.yml:publish")

    for update in (
        {"run": "# sh scripts/ci_native_acceptance.sh native-controls"},
        {"if": "${{ false }}"},
        {"continue-on-error": "${{ true }}"},
    ):
        mutated = json.loads(json.dumps(ci_platform))
        step = next(step for step in mutated["steps"] if step.get("run", "").endswith(" native-controls"))
        step.update(update)
        try:
            _assert_acceptance_steps(mutated, "disabled native-controls")
        except AssertionError:
            continue
        raise AssertionError(f"acceptance checker allowed native-controls mutation: {update}")


def test_reporting_steps_cannot_mask_a_failed_producer() -> None:
    jobs = _load_yaml(CI_WORKFLOW)["jobs"]
    corpus = next(step for step in jobs["corpus-ratchet"]["steps"] if "corpus_report.py" in step.get("run", ""))
    benchmark = next(step for step in jobs["benchmark"]["steps"] if "bench_pipeline.py" in step.get("run", ""))
    for step in (corpus, benchmark):
        _assert_normal_step(step)
        assert step.get("shell") == "bash"
        for line in _executable_lines(step.get("run", "")):
            assert " | tee " not in f" {line} ", line
            if "corpus_report.py" in line or "docker run" in line:
                assert "|" not in line


def test_wolfi_index_race_rejects_a_moved_live_index_and_keeps_the_snapshot() -> None:
    completed = subprocess.run(
        ["sh", str(REPO_ROOT / "scripts" / "repro_wolfi_index_race.sh")],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    assert "legacy-second: fail" in completed.stdout
    assert "pinned-snapshot: pass" in completed.stdout
    assert "does not match snapshot" in completed.stderr
    assert "refusing to download the live index" in completed.stderr


def test_verify_wolfi_toolchain_accepts_only_the_snapshot_digest() -> None:
    script = REPO_ROOT / "docker" / "verify_wolfi_toolchain.sh"
    with tempfile.TemporaryDirectory() as tmp:
        index = Path(tmp) / "APKINDEX.tar.gz"
        payload = b"wolfi-index-bytes"
        index.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        env = {**os.environ, "WOLFI_APKINDEX_FILE": str(index)}
        matched = subprocess.run(
            ["sh", str(script), digest, "x86_64"],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )
        assert matched.returncode == 0, matched.stderr
        mismatched = subprocess.run(
            ["sh", str(script), "b" * 64, "aarch64"],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )
        assert mismatched.returncode != 0
        assert "does not match snapshot" in mismatched.stderr
        unpinned = subprocess.run(
            ["sh", str(script), "unpinned", "x86_64"],
            check=False,
            capture_output=True,
            text=True,
        )
        assert unpinned.returncode == 0, unpinned.stderr


def test_benchmark_upload_sees_a_visible_output_directory() -> None:
    benchmark = _load_yaml(CI_WORKFLOW)["jobs"]["benchmark"]
    upload = next(step for step in benchmark["steps"] if step.get("uses", "").startswith("actions/upload-artifact@"))
    path = upload["with"]["path"]
    assert path == "ci-benchmark/"
    assert not path.startswith(".")
    run_text = "\n".join(_executable_lines(_job_run_text(benchmark)))
    assert "ci-benchmark" in run_text
    assert ".ci-benchmark" not in run_text


if __name__ == "__main__":
    for test in (
        test_ci_workflow_triggers_concurrency_and_hardening,
        test_required_test_gate_depends_only_on_fast_jobs,
        test_quick_job_covers_lint_locks_workflows_docs_and_frontend,
        test_web_e2e_uses_the_ci_python_environment_and_runs_playwright,
        test_python_fast_job_covers_contracts_and_fast_python_subset,
        test_slow_path_preserves_native_matrix_corpus_and_benchmark,
        test_ci_and_release_share_native_acceptance_script_without_inline_duplication,
        test_native_web_builder_supplies_the_playwright_runner_inputs,
        test_native_cache_keys_reject_json_form_copy_before_publishing,
        test_native_cache_key_invalidates_on_any_binary_input_change,
        test_acceptance_script_require_evidence_enforces_complete_cyclonedx_bundle,
        test_dockerfile_native_package_installs_are_bound_to_the_toolchain_snapshot,
        test_native_builds_import_only_toolchain_scoped_caches,
        test_resolve_wolfi_toolchain_hashes_the_snapshot_as_a_standalone_digest,
        test_native_cache_keys_follow_toolchain_snapshot_and_copied_inputs,
        test_native_cache_keys_fail_when_the_hash_utility_fails,
        test_require_evidence_fails_explicitly_when_the_size_utility_fails,
        test_gate_checker_rejects_cycles_masked_jobs_and_partial_success_checks,
        test_acceptance_steps_are_executable_commands_in_order,
        test_reporting_steps_cannot_mask_a_failed_producer,
        test_wolfi_index_race_rejects_a_moved_live_index_and_keeps_the_snapshot,
        test_verify_wolfi_toolchain_accepts_only_the_snapshot_digest,
        test_benchmark_upload_sees_a_visible_output_directory,
    ):
        test()
