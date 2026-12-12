"""Guardrails for the Wolfi snapshot hardening that followed the v3.2.0 security review.

L-1: a missing or empty package list must stop the stage instead of installing nothing.
L-2: the publish gate must check the snapshot provenance against the job's pin.
L-3: the snapshot helpers and package lists must not ship in the runtime image.
Round 1 closes the security pair's follow-ups: whitespace-only lists, the fetcher's
proof install, a host-side pin check on the evidence, the whole-directory COPY guard
and multi-line pin values.
Round 2 (R1-1): a spec shaped like an apk option is rejected, and every apk call puts
`--` before its package operands, so a list cannot turn into an option-only add.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO_ROOT / "Dockerfile"
FETCH_SCRIPT = REPO_ROOT / "docker" / "fetch_wolfi_snapshot.sh"
PACKAGE_DIR = REPO_ROOT / "docker" / "wolfi-packages"
ACCEPTANCE_SCRIPT = REPO_ROOT / "scripts" / "ci_native_acceptance.sh"
WORKFLOWS = (REPO_ROOT / ".github/workflows/ci.yml", REPO_ROOT / ".github/workflows/release.yml")
PACKAGE_STAGES = ("native-base", "python-builder", "runtime-base", "native-runtime", "runtime", "test")
BUILD_HELPERS = ("fetch_wolfi_snapshot.sh", "verify_wolfi_toolchain.sh", "wolfi-packages")
WORDS_ASSIGNMENT = re.compile(
    r"&& pkgs=\$\(sh /wolfi-build/fetch_wolfi_snapshot\.sh words /wolfi-build/wolfi-packages ([a-z-]+)\) && "
)
PIN = "c" * 64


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
        # `--` ends apk's options, so no package word can be parsed as one (R1-1).
        assert add_args.split(" && ", 1)[0].split()[-2:] == ["--", "$pkgs"], run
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
        "&& apk add --no-cache --no-network -- $pkgs && echo installed"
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
    for provenance in ("wolfi-resolved-packages.txt", "wolfi-toolchain-id", "wolfi-build-pin"):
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


# L-2 ------------------------------------------------------------------------


def test_runtime_build_and_publish_gate_pass_the_pin_to_the_verifier() -> None:
    runtime = _stage("runtime")
    assert 'RUN python /usr/share/pcap-hunter/verify_runtime.py --wolfi-pin "$WOLFI_TOOLCHAIN_ID"' in runtime
    assert "ARG WOLFI_TOOLCHAIN_ID=unpinned" in runtime
    assert "printf '%s\\n' \"$WOLFI_TOOLCHAIN_ID\" > /rootfs/usr/share/pcap-hunter/wolfi-build-pin" in _stage(
        "os-bootstrap"
    )

    for path in WORKFLOWS:
        workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        steps = [
            step
            for job in workflow["jobs"].values()
            for step in job.get("steps", [])
            if "ci_native_acceptance.sh verify-runtime" in step.get("run", "")
        ]
        assert steps, path
        for step in steps:
            assert step["env"]["WOLFI_TOOLCHAIN_ID"] == "${{ steps.wolfi.outputs.toolchain }}", path


def _fake_docker(tmp_path: Path) -> tuple[Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    calls = tmp_path / "docker-calls"
    docker = bin_dir / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$*" >> "$DOCKER_CALLS"\n'
        'case "$*" in\n'
        '  *"{{.Os}}/{{.Architecture}}"*) echo linux/arm64 ;;\n'
        '  *"{{.Id}}"*) echo sha256:feed ;;\n'
        '  run*) echo "{}" ;;\n'
        "esac\n",
        encoding="utf-8",
    )
    docker.chmod(0o755)
    return bin_dir, calls


def _verify_runtime_gate(tmp_path: Path, pin: str | None) -> tuple[subprocess.CompletedProcess, Path]:
    bin_dir, calls = _fake_docker(tmp_path)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "DOCKER_CALLS": str(calls),
        "PLATFORM": "linux/arm64",
        "EVIDENCE_DIR": str(tmp_path / "evidence"),
    }
    env.pop("WOLFI_TOOLCHAIN_ID", None)
    if pin is not None:
        env["WOLFI_TOOLCHAIN_ID"] = pin
    completed = subprocess.run(
        ["sh", str(ACCEPTANCE_SCRIPT), "verify-runtime"], check=False, capture_output=True, text=True, env=env
    )
    return completed, calls


def test_publish_gate_runs_the_verifier_with_the_job_pin(tmp_path: Path) -> None:
    completed, calls = _verify_runtime_gate(tmp_path, PIN)
    assert completed.returncode == 0, completed.stderr
    run = next(line for line in calls.read_text(encoding="utf-8").splitlines() if line.startswith("run "))
    assert run.endswith(f"python /usr/share/pcap-hunter/verify_runtime.py --wolfi-pin {PIN}")
    assert "--network none" in run


def test_publish_gate_rejects_an_unpinned_or_missing_pin(tmp_path: Path) -> None:
    for pin in ("unpinned", "", None, PIN[:-1]):
        case = tmp_path / f"case-{pin!s}"
        case.mkdir()
        completed, calls = _verify_runtime_gate(case, pin)
        assert completed.returncode != 0, pin
        assert "WOLFI_TOOLCHAIN_ID" in completed.stderr, pin
        assert not calls.exists(), pin


# Round 1 (security pair follow-ups) -----------------------------------------


def _write_list(directory: Path, group: str, text: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{group}.txt").write_text(text, encoding="utf-8")
    return directory


def test_stage_chain_fails_before_apk_on_a_whitespace_only_list(tmp_path: Path) -> None:
    """N-1 / I-1: spaces, tabs and CR are not packages."""
    packages = _write_list(tmp_path / "packages", "runtime", "# comment\n   \n\t\t\n \t \r\n")
    completed, calls = _run_stage_chain("runtime", packages, tmp_path)
    assert completed.returncode != 0
    assert "package group is empty" in completed.stderr
    assert not calls.exists()


def test_words_trims_each_spec_and_passes_names_separately(tmp_path: Path) -> None:
    packages = _write_list(tmp_path / "packages", "runtime", "  zlib \t\r\n\n# c\n\tpython-3.13>=3.13.18-r0  \n")
    completed, calls = _run_stage_chain("runtime", packages, tmp_path)
    assert completed.returncode == 0, completed.stderr
    assert calls.read_text(encoding="utf-8").split() == [
        "add",
        "--no-cache",
        "--no-network",
        "--",
        "zlib",
        "python-3.13>=3.13.18-r0",
    ]


def test_words_rejects_a_spec_that_could_split_or_glob(tmp_path: Path) -> None:
    for name, spec in (("inner-space", "zlib extra"), ("glob", "*"), ("subst", "$(id)"), ("quote", "'zlib'")):
        packages = _write_list(tmp_path / name, "runtime", f"zlib\n{spec}\n")
        completed, calls = _run_stage_chain("runtime", packages, tmp_path / name)
        assert completed.returncode != 0, name
        assert "invalid package spec" in completed.stderr, name
        assert not calls.exists(), name


def test_every_shipped_package_list_passes_the_spec_check() -> None:
    for path in sorted(PACKAGE_DIR.glob("*.txt")):
        completed = subprocess.run(
            ["sh", str(FETCH_SCRIPT), "words", str(PACKAGE_DIR), path.stem], capture_output=True, text=True
        )
        assert completed.returncode == 0, (path.name, completed.stderr)
        assert completed.stdout.split(), path.name


def _run_fetch_with_stub_apk(tmp_path: Path, package_dir: Path, toolchain_id: str = "unpinned"):
    """Run `fetch` with an apk stub that only answers --print-arch and records every call."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    calls = tmp_path / "apk-calls"
    apk = bin_dir / "apk"
    apk.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$APK_CALLS"\n'
        'if [ "$1" = "--print-arch" ]; then echo x86_64; exit 0; fi\nexit 97\n',
        encoding="utf-8",
    )
    apk.chmod(0o755)
    completed = subprocess.run(
        ["sh", str(FETCH_SCRIPT), "fetch", toolchain_id, "x86_64", str(tmp_path / "snap"), str(package_dir)],
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "APK_CALLS": str(calls)},
    )
    return completed, calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []


def test_fetch_refuses_a_missing_or_empty_bootstrap_list_before_any_download(tmp_path: Path) -> None:
    """I-2: the offline proof install cannot become `apk add` with no packages."""
    cases = {
        "missing": None,
        "empty": "# nothing here\n",
        "whitespace": "  \n\t\n",
        "invalid": "busybox\nbad spec\n",
    }
    for name, text in cases.items():
        packages = tmp_path / name / "packages"
        packages.mkdir(parents=True)
        (packages / "runtime.txt").write_text("zlib\n", encoding="utf-8")
        if text is not None:
            (packages / "bootstrap.txt").write_text(text, encoding="utf-8")
        completed, calls = _run_fetch_with_stub_apk(tmp_path / name, packages)
        assert completed.returncode == 1, name
        assert re.search(r"package group is (missing|empty)|invalid package spec", completed.stderr), name
        # Only the arch probe ran: no index download, no solve, no proof install.
        assert calls == ["--print-arch"], (name, calls)


def test_fetch_proof_install_uses_the_resolved_bootstrap_set() -> None:
    script = FETCH_SCRIPT.read_text(encoding="utf-8")
    body = script[script.index("cmd_fetch() {") :]
    resolved = body.index('bootstrap_specs=$(cmd_words "$package_dir" bootstrap)')
    assert resolved < body.index("apk update"), "bootstrap list must be resolved before the download"
    assert "set -- $bootstrap_specs" in body
    assert "<<EOF" not in body
    assert '$(print_specs "$package_dir/bootstrap.txt")' not in body


_REQUIRED_EVIDENCE = (
    "runner.txt",
    "tested-commit.txt",
    "runtime-image.txt",
    "native-runtime.json",
    "native-controls.json",
    "runtime-scan.json",
    "sbom.json",
    "native-components.json",
)


def _require_evidence(tmp_path: Path, native_runtime: str, pin: str | None) -> subprocess.CompletedProcess:
    evidence = tmp_path / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    for name in _REQUIRED_EVIDENCE:
        (evidence / name).write_text("ok\n", encoding="utf-8")
    (evidence / "sbom.json").write_text('{"bomFormat": "CycloneDX"}\n', encoding="utf-8")
    (evidence / "native-runtime.json").write_text(native_runtime, encoding="utf-8")
    env = {**os.environ, "EVIDENCE_DIR": str(evidence)}
    env.pop("WOLFI_TOOLCHAIN_ID", None)
    if pin is not None:
        env["WOLFI_TOOLCHAIN_ID"] = pin
    return subprocess.run(["sh", str(ACCEPTANCE_SCRIPT), "require-evidence"], capture_output=True, text=True, env=env)


def _native_runtime(build_pin: str = PIN, toolchain_id: str = PIN) -> str:
    import json

    return json.dumps({"schema_version": 1, "wolfi_snapshot": {"toolchain_id": toolchain_id, "build_pin": build_pin}})


def test_require_evidence_ties_the_runtime_evidence_to_the_job_pin(tmp_path: Path) -> None:
    """I-3: the host checks what the in-image verifier reported, with this checkout's code."""
    ok = _require_evidence(tmp_path / "ok", _native_runtime(), PIN)
    assert ok.returncode == 0, ok.stderr

    other = "d" * 64
    for name, document, expected in (
        ("unpinned-image", _native_runtime(build_pin="unpinned"), "wolfi_snapshot.build_pin is 'unpinned'"),
        ("other-marker", _native_runtime(build_pin=other), f"wolfi_snapshot.build_pin is '{other}'"),
        ("other-index", _native_runtime(toolchain_id=other), f"wolfi_snapshot.toolchain_id is '{other}'"),
        ("old-verifier", '{"schema_version": 1, "tools": {}}', "has no wolfi_snapshot record"),
        ("not-a-record", '{"wolfi_snapshot": "yes"}', "has no wolfi_snapshot record"),
    ):
        completed = _require_evidence(tmp_path / name, document, PIN)
        assert completed.returncode != 0, name
        assert expected in completed.stderr, (name, completed.stderr)

    for bad_pin in ("unpinned", PIN[:-1], f"{PIN}\nevil"):
        completed = _require_evidence(tmp_path / f"pin-{len(bad_pin)}-{bad_pin[:3]}", _native_runtime(), bad_pin)
        assert completed.returncode != 0, bad_pin
        assert "must be a 64-character sha256" in completed.stderr, bad_pin


def test_require_evidence_without_a_pin_keeps_working_locally(tmp_path: Path) -> None:
    completed = _require_evidence(tmp_path, "ok\n", None)
    assert completed.returncode == 0, completed.stderr


def test_ci_and_release_pass_the_pin_to_require_evidence() -> None:
    for path in WORKFLOWS:
        workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        steps = [
            step
            for job in workflow["jobs"].values()
            for step in job.get("steps", [])
            if "ci_native_acceptance.sh require-evidence" in step.get("run", "")
        ]
        assert steps, path
        for step in steps:
            assert step["env"]["WOLFI_TOOLCHAIN_ID"] == "${{ steps.wolfi.outputs.toolchain }}", path


def _stage_parents(name: str) -> list[str]:
    """The stage and every stage it is built FROM, nearest first."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    parents = {stage: base for base, stage in re.findall(r"^FROM\s+(\S+)\s+AS\s+(\S+)", text, re.MULTILINE)}
    chain = [name]
    while parents.get(chain[-1]) in parents:
        chain.append(parents[chain[-1]])
    return chain


def test_runtime_and_its_parents_copy_no_whole_docker_directory() -> None:
    """I-4: a bare `docker/` source would ship the helpers whatever their names."""
    chain = _stage_parents("runtime")
    assert chain == ["runtime", "native-runtime", "runtime-base", "os-base"]
    for stage in chain:
        for line in _logical_lines(_stage(stage)):
            if not line.startswith(("COPY ", "ADD ")) or "--from=" in line:
                continue
            sources = line.split()[1:-1]
            sources = [source for source in sources if not source.startswith("--")]
            for source in sources:
                normalized = source.rstrip("/")
                assert normalized not in {"docker", ".", ""}, (stage, line)
                assert not normalized.startswith("docker/wolfi-packages"), (stage, line)
                assert normalized.split("/")[-1] not in BUILD_HELPERS, (stage, line)
    # The unpublished test target keeps its copy so pytest can read the repo (N-3, accepted).
    assert "COPY --chown=runner:runner docker/ ./docker/" in _stage("test")


def _multi_line_pin() -> str:
    return f"{PIN}\nevil"


def test_pin_validators_reject_a_multi_line_value(tmp_path: Path) -> None:
    """I-6: one valid line must not validate the whole value."""
    verify_script = REPO_ROOT / "docker" / "verify_wolfi_toolchain.sh"
    toolchain = subprocess.run(["sh", str(verify_script), _multi_line_pin(), "x86_64"], capture_output=True, text=True)
    assert toolchain.returncode == 1
    assert "expected a 64-character sha256" in toolchain.stderr

    packages = _write_list(tmp_path / "packages", "bootstrap", "busybox\n")
    fetch, calls = _run_fetch_with_stub_apk(tmp_path, packages, toolchain_id=_multi_line_pin())
    assert fetch.returncode == 1
    assert "expected a 64-character sha256" in fetch.stderr
    assert calls == ["--print-arch"]

    gate, docker_calls = _verify_runtime_gate(tmp_path / "gate", _multi_line_pin())
    assert gate.returncode != 0
    assert "64-character sha256" in gate.stderr
    assert not docker_calls.exists()

    keys = subprocess.run(
        ["sh", str(ACCEPTANCE_SCRIPT), "native-cache-keys"],
        capture_output=True,
        text=True,
        env={**os.environ, "ARCH": "amd64", "ZEEK_BUILD_JOBS": "2", "WOLFI_TOOLCHAIN_ID": _multi_line_pin()},
    )
    assert keys.returncode == 2
    assert "WOLFI_TOOLCHAIN_ID must be a 64-character sha256" in keys.stderr

    for valid in (PIN, "0123456789abcdef" * 4):
        ok = subprocess.run(
            ["sh", str(verify_script), valid, "x86_64"],
            capture_output=True,
            text=True,
            env={**os.environ, "WOLFI_APKINDEX_FILE": "/dev/null"},
        )
        # A valid pin passes validation and reaches the snapshot check.
        assert "expected a 64-character sha256" not in ok.stderr, valid


def test_words_prints_nothing_when_any_spec_is_invalid(tmp_path: Path) -> None:
    """A valid first line must not escape when a later line is rejected."""
    packages = _write_list(tmp_path / "packages", "bootstrap", "busybox\napk-tools\nbad spec\n")
    completed = subprocess.run(
        ["sh", str(FETCH_SCRIPT), "words", str(packages), "bootstrap"], capture_output=True, text=True
    )
    assert completed.returncode == 1
    assert completed.stdout == ""
    assert "invalid package spec" in completed.stderr
    script = FETCH_SCRIPT.read_text(encoding="utf-8")
    # busybox sh ignores set -e in a function run inside $(...); every caller checks the status itself.
    assert 'specs=$(print_specs "$package_dir/$group.txt") || exit 1' in script
    assert 'bootstrap_specs=$(cmd_words "$package_dir" bootstrap) || exit 1' in script


# Round 2 (R1-1: option-shaped specs) ----------------------------------------

# Each list is a complete package group that, without the fix, `words` accepted and apk
# parsed as options only, so `apk add` succeeded without installing anything.
OPTION_SHAPED_LISTS = {
    "no-network": "--no-network\n",
    "no-scripts": "--no-scripts\n",
    "virtual-one-line": "--virtual empty-group\n",
    "virtual-two-lines": "--virtual\nempty-group\n",
    "short-option": "-v\n",
    "after-a-package": "zlib\n--no-scripts\n",
}


def test_stage_chain_rejects_option_shaped_specs_before_apk(tmp_path: Path) -> None:
    for name, text in OPTION_SHAPED_LISTS.items():
        packages = _write_list(tmp_path / name / "packages", "runtime", text)
        completed, calls = _run_stage_chain("runtime", packages, tmp_path / name)
        assert completed.returncode != 0, name
        assert "invalid package spec" in completed.stderr, (name, completed.stderr)
        assert "installed" not in completed.stdout, name
        assert not calls.exists(), name
        words = subprocess.run(
            ["sh", str(FETCH_SCRIPT), "words", str(packages), "runtime"], capture_output=True, text=True
        )
        assert words.returncode == 1, name
        assert words.stdout == "", name


def test_words_requires_each_spec_to_start_with_a_letter_or_digit(tmp_path: Path) -> None:
    for name, spec in (("dot", ".hidden"), ("underscore", "_x"), ("plus", "+x"), ("constraint", ">=1.0")):
        packages = _write_list(tmp_path / name, "runtime", f"zlib\n{spec}\n")
        completed = subprocess.run(
            ["sh", str(FETCH_SCRIPT), "words", str(packages), "runtime"], capture_output=True, text=True
        )
        assert completed.returncode == 1, name
        assert "invalid package spec" in completed.stderr, name
    ok = _write_list(tmp_path / "ok", "runtime", "3proxy\nso:libzstd.so.1\npython-3.13>=3.13.18_git20261030-r0\n")
    completed = subprocess.run(["sh", str(FETCH_SCRIPT), "words", str(ok), "runtime"], capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.split() == ["3proxy", "so:libzstd.so.1", "python-3.13>=3.13.18_git20261030-r0"]


def test_fetch_proof_install_refuses_option_shaped_bootstrap_specs(tmp_path: Path) -> None:
    """The offline proof cannot become an option-only `apk add` that installs nothing."""
    for name, text in OPTION_SHAPED_LISTS.items():
        packages = tmp_path / name / "packages"
        packages.mkdir(parents=True)
        (packages / "runtime.txt").write_text("zlib\n", encoding="utf-8")
        (packages / "bootstrap.txt").write_text(f"busybox\n{text}", encoding="utf-8")
        completed, calls = _run_fetch_with_stub_apk(tmp_path / name, packages)
        assert completed.returncode == 1, name
        assert "invalid package spec" in completed.stderr, (name, completed.stderr)
        # Only the arch probe ran: no index download, no solve, no proof install.
        assert calls == ["--print-arch"], (name, calls)


def test_fetcher_ends_apk_options_before_every_package_list() -> None:
    script = FETCH_SCRIPT.read_text(encoding="utf-8")
    body = script[script.index("cmd_fetch() {") :]
    logical = _logical_lines(body)
    simulate = [line for line in logical if "add --simulate" in line]
    fetch = [line for line in logical if line.startswith("apk fetch ")]
    proof = [line for line in logical if "--initdb --no-cache --no-network" in line]
    assert len(simulate) == 1, simulate
    assert simulate[0].endswith('add --simulate -- "$@" > "$sim_out" 2> "$sim_err"; then'), simulate
    assert len(fetch) == 1, fetch
    assert fetch[0].endswith('-R -o "$out" -- "$@"'), fetch
    assert len(proof) == 1, proof
    assert proof[0].endswith('add -- "$@"'), proof
    # The only apk calls that pass "$@" are the three above.
    assert sum('"$@"' in line and "apk" in line for line in logical if "set --" not in line) == 3
