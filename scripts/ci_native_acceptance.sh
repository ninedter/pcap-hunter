#!/bin/sh
# Shared native-image build-cache and acceptance controls for CI and release workflows.
# Kept strictly POSIX sh so it runs identically on Ubuntu, Wolfi, and macOS hosts.
set -eu

TRIVY_IMAGE="aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c"
EVIDENCE_DIR="${EVIDENCE_DIR:-.ci-evidence}"
CANDIDATE_IMAGE="${CANDIDATE_IMAGE:-pcap-hunter:candidate}"
TEST_IMAGE="${TEST_IMAGE:-pcap-hunter:test}"
GITHUB_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"

hash_stdin_16() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk '{print substr($1, 1, 16)}'
    else
        shasum -a 256 | awk '{print substr($1, 1, 16)}'
    fi
}

require_env() {
    var_name="$1"
    eval "var_val=\${$var_name:-}"
    if [ -z "$var_val" ]; then
        printf 'ci_native_acceptance.sh: missing required environment variable %s\n' "$var_name" >&2
        exit 2
    fi
}

cmd_native_cache_keys() {
    require_env ARCH
    require_env ZEEK_BUILD_JOBS
    dockerfile="${DOCKERFILE_PATH:-Dockerfile}"
    components="${NATIVE_COMPONENTS_PATH:-docker/native-components.json}"

    if [ ! -f "$dockerfile" ] || [ ! -f "$components" ]; then
        printf 'ci_native_acceptance.sh: missing %s or %s\n' "$dockerfile" "$components" >&2
        exit 2
    fi

    zeek_line=$(awk '/^FROM[[:space:]].*[[:space:]]AS[[:space:]]+zeek-builder([[:space:]]|$)/ {print NR; exit}' "$dockerfile")
    wireshark_line=$(awk '/^FROM[[:space:]].*[[:space:]]AS[[:space:]]+wireshark-builder([[:space:]]|$)/ {print NR; exit}' "$dockerfile")
    python_line=$(awk '/^FROM[[:space:]].*[[:space:]]AS[[:space:]]+python-builder([[:space:]]|$)/ {print NR; exit}' "$dockerfile")

    if [ -n "$zeek_line" ] && [ -n "$wireshark_line" ] && [ -n "$python_line" ] \
        && [ "$zeek_line" -lt "$wireshark_line" ] && [ "$wireshark_line" -lt "$python_line" ]; then
        zeek_key=$(
            {
                printf 'zeek-stage-v1\narch=%s\nzeek_build_jobs=%s\n' "$ARCH" "$ZEEK_BUILD_JOBS"
                awk -v end="$wireshark_line" 'NR < end {print}' "$dockerfile"
                cat "$components"
            } | hash_stdin_16
        )
        tshark_key=$(
            {
                printf 'tshark-stage-v1\narch=%s\n' "$ARCH"
                awk -v zstart="$zeek_line" -v wstart="$wireshark_line" -v pend="$python_line" \
                    'NR < zstart || (NR >= wstart && NR < pend) {print}' "$dockerfile"
                cat "$components"
            } | hash_stdin_16
        )
    else
        # Fail closed if Dockerfile stage markers changed: hash the entire Dockerfile so
        # a stale cache can never silently serve a wrong native binary.
        zeek_key=$(
            {
                printf 'zeek-fallback-v1\narch=%s\nzeek_build_jobs=%s\n' "$ARCH" "$ZEEK_BUILD_JOBS"
                cat "$dockerfile" "$components"
            } | hash_stdin_16
        )
        tshark_key=$(
            {
                printf 'tshark-fallback-v1\narch=%s\nzeek_build_jobs=%s\n' "$ARCH" "$ZEEK_BUILD_JOBS"
                cat "$dockerfile" "$components"
            } | hash_stdin_16
        )
    fi

    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        {
            printf 'zeek=%s\n' "$zeek_key"
            printf 'tshark=%s\n' "$tshark_key"
        } >> "$GITHUB_OUTPUT"
    else
        printf 'zeek=%s\ntshark=%s\n' "$zeek_key" "$tshark_key"
    fi
}

cmd_record_runner_identity() {
    require_env EXPECTED_MACHINE
    mkdir -p "$EVIDENCE_DIR"
    test "$(uname -m)" = "$EXPECTED_MACHINE"
    if [ -n "${EXPECTED_SHA:-}" ]; then
        test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
    fi
    uname -a > "$EVIDENCE_DIR/runner.txt"
    docker version >> "$EVIDENCE_DIR/runner.txt"
    git rev-parse HEAD > "$EVIDENCE_DIR/tested-commit.txt"
}

cmd_run_test_image() {
    docker run --rm --init --network none --no-healthcheck \
        -v "$GITHUB_WORKSPACE/.github/workflows/ci.yml:/ci.yml:ro" \
        -v "$GITHUB_WORKSPACE/.github/workflows/release.yml:/release.yml:ro" \
        -v "$GITHUB_WORKSPACE/scripts/release_tagging.py:/release-tagging.py:ro" \
        -v "$GITHUB_WORKSPACE/scripts/ci_native_acceptance.sh:/ci-native-acceptance.sh:ro" \
        -e PCAP_HUNTER_CI_WORKFLOW=/ci.yml \
        -e PCAP_HUNTER_RELEASE_WORKFLOW=/release.yml \
        -e PCAP_HUNTER_RELEASE_TAGGING=/release-tagging.py \
        -e PCAP_HUNTER_ACCEPTANCE_SCRIPT=/ci-native-acceptance.sh \
        "$TEST_IMAGE"
}

cmd_test_web_builder() {
    require_env PLATFORM
    docker buildx build --load --platform "$PLATFORM" --target web-builder -t pcap-hunter:web-test .
    docker run --rm \
        -v "$GITHUB_WORKSPACE/prototype-friendly-ui/tests:/web/tests:ro" \
        -v "$GITHUB_WORKSPACE/prototype-friendly-ui/scripts:/web/scripts:ro" \
        -v "$GITHUB_WORKSPACE/prototype-friendly-ui/worker:/web/worker:ro" \
        -v "$GITHUB_WORKSPACE/prototype-friendly-ui/.openai:/web/.openai:ro" \
        --entrypoint sh pcap-hunter:web-test -c 'npm run build && npm run test:ui && npm audit --omit=dev'
}

cmd_build_runtime_candidate() {
    require_env PLATFORM
    require_env ZEEK_BUILD_JOBS
    # The build arg is part of the Zeek layer's cache key: it must match the
    # test-image build above or this step recompiles Zeek from source.
    docker buildx build --load --platform "$PLATFORM" --target runtime \
        --build-arg "ZEEK_BUILD_JOBS=$ZEEK_BUILD_JOBS" -t "$CANDIDATE_IMAGE" .
}

cmd_worker_isolation() {
    socket_gid=$(stat -c '%g' /var/run/docker.sock)
    docker run --rm --network none --group-add "$socket_gid" \
        -v /var/run/docker.sock:/var/run/docker.sock:ro \
        -e PCAP_HUNTER_TEST_IMAGE="$CANDIDATE_IMAGE" \
        --entrypoint python "$TEST_IMAGE" tests/acceptance/worker_isolation.py
}

cmd_verify_runtime() {
    require_env PLATFORM
    mkdir -p "$EVIDENCE_DIR"
    test "$(docker image inspect "$CANDIDATE_IMAGE" --format '{{.Os}}/{{.Architecture}}')" = "$PLATFORM"
    docker image inspect "$CANDIDATE_IMAGE" --format '{{.Id}}' > "$EVIDENCE_DIR/runtime-image.txt"
    docker run --rm --network none "$CANDIDATE_IMAGE" python /usr/share/pcap-hunter/verify_runtime.py \
        > "$EVIDENCE_DIR/native-runtime.json"
    cat "$EVIDENCE_DIR/native-runtime.json"
}

cmd_native_controls() {
    mkdir -p "$EVIDENCE_DIR"
    docker run --rm --init --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,size=1g,mode=1777 \
        --cap-drop ALL --security-opt no-new-privileges:true \
        -v "$GITHUB_WORKSPACE/tests/fixtures:/fixtures:ro" \
        -v "$GITHUB_WORKSPACE/tests/acceptance/native_runtime.py:/native-runtime.py:ro" \
        --entrypoint python "$CANDIDATE_IMAGE" /native-runtime.py > "$EVIDENCE_DIR/native-controls.json"
    cat "$EVIDENCE_DIR/native-controls.json"
}

cmd_trivy_scan() {
    require_env RUNNER_TEMP
    mkdir -p "$EVIDENCE_DIR"
    cp docker/native-components.json "$EVIDENCE_DIR/"
    trivy_cache="$RUNNER_TEMP/trivy-cache"
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$trivy_cache:/root/.cache/trivy" \
        -v "$PWD/$EVIDENCE_DIR:/results" "$TRIVY_IMAGE" image \
        --scanners vuln,secret,misconfig --image-config-scanners misconfig,secret \
        --format json --output /results/runtime-scan.json "$CANDIDATE_IMAGE"
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$trivy_cache:/root/.cache/trivy" \
        -v "$PWD/$EVIDENCE_DIR:/results" "$TRIVY_IMAGE" image \
        --format cyclonedx --output /results/sbom.json "$CANDIDATE_IMAGE"
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$trivy_cache:/root/.cache/trivy" \
        "$TRIVY_IMAGE" image --scanners vuln --severity HIGH,CRITICAL --exit-code 1 "$CANDIDATE_IMAGE"
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$trivy_cache:/root/.cache/trivy" \
        "$TRIVY_IMAGE" image --scanners secret --exit-code 1 "$CANDIDATE_IMAGE"
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$trivy_cache:/root/.cache/trivy" \
        "$TRIVY_IMAGE" image --scanners misconfig --image-config-scanners misconfig \
        --severity HIGH,CRITICAL --exit-code 1 "$CANDIDATE_IMAGE"
}

cmd_require_evidence() {
    for file in \
        runner.txt \
        tested-commit.txt \
        runtime-image.txt \
        native-runtime.json \
        native-controls.json \
        runtime-scan.json \
        sbom.json \
        native-components.json
    do
        test -s "$EVIDENCE_DIR/$file"
    done
    python3 -c 'import json, sys; assert json.load(open(sys.argv[1], encoding="utf-8"))["bomFormat"] == "CycloneDX"' \
        "$EVIDENCE_DIR/sbom.json"
    # actions/attest accepts a JSON SBOM up to 16 MiB; enforce before publishing and in CI.
    sbom_bytes=$(wc -c < "$EVIDENCE_DIR/sbom.json" | tr -d '[:space:]')
    test "$sbom_bytes" -le 16777216
}

if [ "$#" -ne 1 ]; then
    printf 'usage: %s <subcommand>\n' "$0" >&2
    exit 2
fi

case "$1" in
    native-cache-keys) cmd_native_cache_keys ;;
    record-runner-identity) cmd_record_runner_identity ;;
    run-test-image) cmd_run_test_image ;;
    test-web-builder) cmd_test_web_builder ;;
    build-runtime-candidate) cmd_build_runtime_candidate ;;
    worker-isolation) cmd_worker_isolation ;;
    verify-runtime) cmd_verify_runtime ;;
    native-controls) cmd_native_controls ;;
    trivy-scan) cmd_trivy_scan ;;
    require-evidence) cmd_require_evidence ;;
    *)
        printf 'ci_native_acceptance.sh: unknown subcommand: %s\n' "$1" >&2
        exit 2
        ;;
esac
