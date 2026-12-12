#!/bin/sh
# Shared native-image build-cache and acceptance controls for CI and release workflows.
# Kept strictly POSIX sh so it runs identically on Ubuntu, Wolfi, and macOS hosts.
set -eu

TRIVY_IMAGE="aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c"
EVIDENCE_DIR="${EVIDENCE_DIR:-.ci-evidence}"
CANDIDATE_IMAGE="${CANDIDATE_IMAGE:-pcap-hunter:candidate}"
TEST_IMAGE="${TEST_IMAGE:-pcap-hunter:test}"
GITHUB_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"

# Hash one complete file as its own command. POSIX `set -e` does not see a
# failing hash utility when it is the first command of a pipeline, which used
# to publish empty cache keys and collapse the scope to architecture only.
digest_file() {
    file=$1
    hash_out=$(mktemp) || exit 1
    # `set -e` would exit before the status is recorded, hiding which utility failed.
    set +e
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" > "$hash_out"
        status=$?
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" > "$hash_out"
        status=$?
    else
        set -e
        printf 'ci_native_acceptance.sh: sha256sum or shasum is required\n' >&2
        exit 1
    fi
    set -e
    if [ "$status" -ne 0 ]; then
        rm -f "$hash_out"
        exit "$status"
    fi
    DIGEST_HEX=$(awk 'NR == 1 { print $1; exit }' "$hash_out")
    status=$?
    rm -f "$hash_out"
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    # A failing pipeline must reach the message below, not stop the script under set -e.
    status=0
    printf '%s' "$DIGEST_HEX" | awk 'BEGIN { ok = 0 } { if (NR == 1 && length($0) == 64 && $0 !~ /[^0-9a-f]/) ok = 1 } END { exit (ok && NR == 1) ? 0 : 1 }' || status=$?
    if [ "$status" -ne 0 ]; then
        printf 'ci_native_acceptance.sh: hash utility returned an invalid digest\n' >&2
        exit 1
    fi
}

apk_arch_for() {
    case $1 in
        amd64) printf '%s' x86_64 ;;
        arm64) printf '%s' aarch64 ;;
        *)
            printf 'ci_native_acceptance.sh: unsupported ARCH %s\n' "$1" >&2
            return 2
            ;;
    esac
}

# Print context paths copied or bind-mounted by Dockerfile lines in [start, end).
list_native_sources() {
    dockerfile=$1
    start=$2
    end=$3
    out=$4
    awk -v start="$start" -v end="$end" '
        function flush() {
            if (buf == "") return
            if (toupper(buf) ~ /^(COPY|ADD)[[:space:]]/) {
                args = buf
                sub(/^[^[:space:]]+[[:space:]]+/, "", args)
                from_stage = 0
                while (args ~ /^--[^[:space:]]+[[:space:]]+/) {
                    if (args ~ /^--from=/) from_stage = 1
                    sub(/^--[^[:space:]]+[[:space:]]+/, "", args)
                }
                if (args ~ /^\[/) {
                    buf = ""
                    exit 64
                }
                if (!from_stage) {
                    n = split(args, tokens, /[[:space:]]+/)
                    for (i = 1; i < n; i++) print tokens[i]
                }
            }
            rest = buf
            while (match(rest, /type=bind,[^[:space:]]*/)) {
                mount = substr(rest, RSTART, RLENGTH)
                rest = substr(rest, RSTART + RLENGTH)
                # A mount from another stage is not a build-context file.
                # The captured Wolfi snapshot is already named by the toolchain id.
                if (mount ~ /from=/) continue
                if (match(mount, /source=[^,]+/)) {
                    print substr(mount, RSTART + 7, RLENGTH - 7)
                }
            }
            buf = ""
        }
        {
            if (NR < start) next
            if (end > 0 && NR >= end) next
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (buf != "") {
                buf = buf " " line
            } else {
                buf = line
            }
            if (buf ~ /\\$/) {
                sub(/\\$/, "", buf)
                next
            }
            flush()
        }
        END { flush() }
    ' "$dockerfile" > "$out" || {
        status=$?
        if [ "$status" -eq 64 ]; then
            printf 'ci_native_acceptance.sh: JSON-form COPY/ADD is unsupported in native cache inputs: %s\n' \
                "$dockerfile" >&2
        fi
        exit "$status"
    }
}

append_hashed_file() {
    manifest=$1
    context=$2
    rel=$3
    target="$context/$rel"
    if [ ! -f "$target" ]; then
        printf 'ci_native_acceptance.sh: native context file is missing: %s\n' "$rel" >&2
        exit 2
    fi
    printf 'FILE %s\n' "$rel" >> "$manifest" || exit 1
    cat "$target" >> "$manifest" || exit 1
    printf '\n' >> "$manifest" || exit 1
}

append_source_manifest() {
    sources=$1
    context=$2
    manifest=$3
    sorted=$(mktemp) || exit 1
    sort -u "$sources" > "$sorted"
    status=$?
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    while IFS= read -r raw || [ -n "$raw" ]; do
        [ -n "$raw" ] || continue
        path=$raw
        case $path in
            \"*\") path=${path#\"}; path=${path%\"} ;;
            \'*\') path=${path#\'}; path=${path%\'} ;;
        esac
        path=$(printf '%s' "$path" | sed \
            -e "s|\${WOLFI_APK_ARCH}|${WOLFI_APK_ARCH}|g" \
            -e "s|\\\$WOLFI_APK_ARCH|${WOLFI_APK_ARCH}|g" \
            -e "s|\${TARGETARCH}|${ARCH}|g" \
            -e "s|\\\$TARGETARCH|${ARCH}|g" \
            -e "s|\${WOLFI_TOOLCHAIN_ID}|${WOLFI_TOOLCHAIN_ID}|g" \
            -e "s|\\\$WOLFI_TOOLCHAIN_ID|${WOLFI_TOOLCHAIN_ID}|g")
        status=$?
        if [ "$status" -ne 0 ]; then
            exit "$status"
        fi
        case $path in
            *\$*)
                printf 'ci_native_acceptance.sh: unresolved native context path %s\n' "$path" >&2
                exit 2
                ;;
        esac
        target="$context/$path"
        if [ ! -e "$target" ]; then
            printf 'ci_native_acceptance.sh: native context file is missing: %s\n' "$path" >&2
            exit 2
        fi
        if [ -d "$target" ]; then
            listing=$(mktemp) || exit 1
            find "$target" -type f > "$listing"
            status=$?
            if [ "$status" -ne 0 ]; then
                exit "$status"
            fi
            sort "$listing" -o "$listing"
            while IFS= read -r file || [ -n "$file" ]; do
                [ -n "$file" ] || continue
                rel=${file#"$context"/}
                append_hashed_file "$manifest" "$context" "$rel"
            done < "$listing"
            rm -f "$listing"
        else
            append_hashed_file "$manifest" "$context" "$path"
        fi
    done < "$sorted"
    rm -f "$sorted"
}

append_tree_manifest() {
    dir=$1
    context=$2
    manifest=$3
    if [ ! -d "$dir" ]; then
        printf 'ci_native_acceptance.sh: native context directory is missing: %s\n' "$dir" >&2
        exit 2
    fi
    listing=$(mktemp) || exit 1
    find "$dir" -type f > "$listing"
    status=$?
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    sort "$listing" -o "$listing"
    while IFS= read -r file || [ -n "$file" ]; do
        [ -n "$file" ] || continue
        rel=${file#"$context"/}
        append_hashed_file "$manifest" "$context" "$rel"
    done < "$listing"
    rm -f "$listing"
}

stage_digest_16() {
    stage=$1
    digest_file "$stage"
    rm -f "$stage"
    HASH16=$(printf '%.16s' "$DIGEST_HEX")
}

require_env() {
    var_name="$1"
    eval "var_val=\${$var_name:-}"
    if [ -z "$var_val" ]; then
        printf 'ci_native_acceptance.sh: missing required environment variable %s\n' "$var_name" >&2
        exit 2
    fi
}

cmd_resolve_wolfi_toolchain() {
    # This digest invalidates the native cache when the index changes. The
    # image build downloads this index once and installs every later package
    # from that signed snapshot with the network disabled.
    require_env ARCH
    apk_arch=$(apk_arch_for "$ARCH")
    status=$?
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi

    snapshot=$(mktemp) || exit 1
    if [ -n "${WOLFI_APKINDEX_FILE:-}" ]; then
        if [ ! -s "$WOLFI_APKINDEX_FILE" ]; then
            printf 'ci_native_acceptance.sh: Wolfi APKINDEX snapshot is missing or empty\n' >&2
            exit 2
        fi
        cat "$WOLFI_APKINDEX_FILE" > "$snapshot" || exit 1
    else
        url="https://packages.wolfi.dev/os/${apk_arch}/APKINDEX.tar.gz"
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL "$url" -o "$snapshot"
            status=$?
        elif command -v wget >/dev/null 2>&1; then
            wget -q -O "$snapshot" "$url"
            status=$?
        else
            printf 'ci_native_acceptance.sh: curl or wget is required to resolve the Wolfi index\n' >&2
            exit 1
        fi
        if [ "$status" -ne 0 ]; then
            exit "$status"
        fi
        if [ ! -s "$snapshot" ]; then
            printf 'ci_native_acceptance.sh: Wolfi APKINDEX download was empty\n' >&2
            exit 1
        fi
    fi
    digest_file "$snapshot"
    rm -f "$snapshot"

    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        {
            printf 'toolchain=%s\n' "$DIGEST_HEX"
            printf 'apk_arch=%s\n' "$apk_arch"
        } >> "$GITHUB_OUTPUT"
    else
        printf 'toolchain=%s\napk_arch=%s\n' "$DIGEST_HEX" "$apk_arch"
    fi
}

cmd_native_cache_keys() {
    require_env ARCH
    require_env ZEEK_BUILD_JOBS
    require_env WOLFI_TOOLCHAIN_ID
    # A failing pipeline must reach the message below, not stop the script under set -e.
    status=0
    printf '%s' "$WOLFI_TOOLCHAIN_ID" | awk 'BEGIN { ok = 0 } { if (NR == 1 && length($0) == 64 && $0 !~ /[^0-9a-f]/) ok = 1 } END { exit (ok && NR == 1) ? 0 : 1 }' || status=$?
    if [ "$status" -ne 0 ]; then
        printf 'ci_native_acceptance.sh: WOLFI_TOOLCHAIN_ID must be a 64-character sha256\n' >&2
        exit 2
    fi
    WOLFI_APK_ARCH=$(apk_arch_for "$ARCH")
    status=$?
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    dockerfile="${DOCKERFILE_PATH:-Dockerfile}"
    components="${NATIVE_COMPONENTS_PATH:-docker/native-components.json}"
    context="${NATIVE_CONTEXT:-$(dirname "$dockerfile")}"

    if [ ! -f "$dockerfile" ] || [ ! -f "$components" ]; then
        printf 'ci_native_acceptance.sh: missing %s or %s\n' "$dockerfile" "$components" >&2
        exit 2
    fi

    zeek_line=$(awk '/^FROM[[:space:]].*[[:space:]]AS[[:space:]]+zeek-builder([[:space:]]|$)/ {print NR; exit}' "$dockerfile")
    wireshark_line=$(awk '/^FROM[[:space:]].*[[:space:]]AS[[:space:]]+wireshark-builder([[:space:]]|$)/ {print NR; exit}' "$dockerfile")
    python_line=$(awk '/^FROM[[:space:]].*[[:space:]]AS[[:space:]]+python-builder([[:space:]]|$)/ {print NR; exit}' "$dockerfile")

    # Keys are computed fully, then published. A hash failure must not emit zeek=
    # or tshark=, or cache imports collapse to an architecture-only scope.
    if [ -n "$zeek_line" ] && [ -n "$wireshark_line" ] && [ -n "$python_line" ] \
        && [ "$zeek_line" -lt "$wireshark_line" ] && [ "$wireshark_line" -lt "$python_line" ]; then
        zeek_sources=$(mktemp) || exit 1
        tshark_sources=$(mktemp) || exit 1
        list_native_sources "$dockerfile" 1 "$wireshark_line" "$zeek_sources"
        list_native_sources "$dockerfile" 1 "$zeek_line" "$tshark_sources"
        list_native_sources "$dockerfile" "$wireshark_line" "$python_line" "$tshark_sources.append"
        cat "$tshark_sources.append" >> "$tshark_sources" || exit 1
        rm -f "$tshark_sources.append"

        zeek_manifest=$(mktemp) || exit 1
        tshark_manifest=$(mktemp) || exit 1
        append_source_manifest "$zeek_sources" "$context" "$zeek_manifest"
        append_source_manifest "$tshark_sources" "$context" "$tshark_manifest"
        rm -f "$zeek_sources" "$tshark_sources"

        zeek_stage=$(mktemp) || exit 1
        printf 'zeek-stage-v2\narch=%s\nzeek_build_jobs=%s\ntoolchain=%s\napk_arch=%s\n' \
            "$ARCH" "$ZEEK_BUILD_JOBS" "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" > "$zeek_stage" || exit 1
        awk -v end="$wireshark_line" 'NR < end {print}' "$dockerfile" >> "$zeek_stage" || exit 1
        cat "$components" >> "$zeek_stage" || exit 1
        cat "$zeek_manifest" >> "$zeek_stage" || exit 1
        stage_digest_16 "$zeek_stage"
        zeek_key=$HASH16

        tshark_stage=$(mktemp) || exit 1
        printf 'tshark-stage-v2\narch=%s\ntoolchain=%s\napk_arch=%s\n' \
            "$ARCH" "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" > "$tshark_stage" || exit 1
        awk -v zstart="$zeek_line" -v wstart="$wireshark_line" -v pend="$python_line" \
            'NR < zstart || (NR >= wstart && NR < pend) {print}' "$dockerfile" >> "$tshark_stage" || exit 1
        cat "$components" >> "$tshark_stage" || exit 1
        cat "$tshark_manifest" >> "$tshark_stage" || exit 1
        stage_digest_16 "$tshark_stage"
        tshark_key=$HASH16
        rm -f "$zeek_manifest" "$tshark_manifest"
    else
        # Fail closed if Dockerfile stage markers changed: hash the Dockerfile,
        # the toolchain snapshot, and every file under docker/ so a patch or
        # build script cannot keep serving a stale native binary.
        list_native_sources "$dockerfile" 1 0 /dev/null
        zeek_manifest=$(mktemp) || exit 1
        append_tree_manifest "$context/docker" "$context" "$zeek_manifest"
        zeek_stage=$(mktemp) || exit 1
        printf 'zeek-fallback-v2\narch=%s\nzeek_build_jobs=%s\ntoolchain=%s\napk_arch=%s\n' \
            "$ARCH" "$ZEEK_BUILD_JOBS" "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" > "$zeek_stage" || exit 1
        cat "$dockerfile" >> "$zeek_stage" || exit 1
        cat "$components" >> "$zeek_stage" || exit 1
        cat "$zeek_manifest" >> "$zeek_stage" || exit 1
        stage_digest_16 "$zeek_stage"
        zeek_key=$HASH16

        tshark_stage=$(mktemp) || exit 1
        printf 'tshark-fallback-v2\narch=%s\nzeek_build_jobs=%s\ntoolchain=%s\napk_arch=%s\n' \
            "$ARCH" "$ZEEK_BUILD_JOBS" "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" > "$tshark_stage" || exit 1
        cat "$dockerfile" >> "$tshark_stage" || exit 1
        cat "$components" >> "$tshark_stage" || exit 1
        cat "$zeek_manifest" >> "$tshark_stage" || exit 1
        stage_digest_16 "$tshark_stage"
        tshark_key=$HASH16
        rm -f "$zeek_manifest"
    fi

    if [ -z "$zeek_key" ] || [ -z "$tshark_key" ]; then
        printf 'ci_native_acceptance.sh: refused to publish empty native cache keys\n' >&2
        exit 1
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
    # The Node runner tests load the Playwright config and use a writable e2e
    # tree for generated results. Copy it into the disposable container.
    # The image holds only the build inputs. Mount every other file the node
    # tests read: the saved-evidence fixtures in web/tests-unit and the UI API
    # contract at the repo-root path that ../../docs resolves to from /web/tests.
    docker run --rm \
        -v "$GITHUB_WORKSPACE/web/tests:/web/tests:ro" \
        -v "$GITHUB_WORKSPACE/web/tests-unit:/web/tests-unit:ro" \
        -v "$GITHUB_WORKSPACE/docs/api/ui-openapi.json:/docs/api/ui-openapi.json:ro" \
        -v "$GITHUB_WORKSPACE/web/scripts:/web/scripts:ro" \
        -v "$GITHUB_WORKSPACE/web/worker:/web/worker:ro" \
        -v "$GITHUB_WORKSPACE/web/.openai:/web/.openai:ro" \
        -v "$GITHUB_WORKSPACE/web/e2e:/tmp/workbench-e2e:ro" \
        -v "$GITHUB_WORKSPACE/web/playwright.config.mjs:/web/playwright.config.mjs:ro" \
        --entrypoint sh pcap-hunter:web-test -c \
        'mkdir -p e2e && cp -R /tmp/workbench-e2e/. e2e/ && npm run build && npm run test:ui && npm audit --omit=dev'
}

cmd_build_runtime_candidate() {
    require_env PLATFORM
    require_env ZEEK_BUILD_JOBS
    require_env WOLFI_TOOLCHAIN_ID
    require_env WOLFI_APK_ARCH
    # These build args are part of the native layer cache key. They must match
    # the test-image build above or this step recompiles Zeek from source.
    docker buildx build --load --platform "$PLATFORM" --target runtime \
        --build-arg "ZEEK_BUILD_JOBS=$ZEEK_BUILD_JOBS" \
        --build-arg "WOLFI_TOOLCHAIN_ID=$WOLFI_TOOLCHAIN_ID" \
        --build-arg "WOLFI_APK_ARCH=$WOLFI_APK_ARCH" \
        -t "$CANDIDATE_IMAGE" .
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
    require_env WOLFI_TOOLCHAIN_ID
    # A published image must come from the pinned snapshot this job resolved.
    # "unpinned" is for local builds only and fails here.
    printf '%s' "$WOLFI_TOOLCHAIN_ID" | awk 'BEGIN { ok = 0 } { if (NR == 1 && length($0) == 64 && $0 !~ /[^0-9a-f]/) ok = 1 } END { exit (ok && NR == 1) ? 0 : 1 }' || {
        printf 'ci_native_acceptance.sh: verify-runtime needs WOLFI_TOOLCHAIN_ID as a 64-character sha256\n' >&2
        exit 1
    }
    mkdir -p "$EVIDENCE_DIR"
    test "$(docker image inspect "$CANDIDATE_IMAGE" --format '{{.Os}}/{{.Architecture}}')" = "$PLATFORM"
    docker image inspect "$CANDIDATE_IMAGE" --format '{{.Id}}' > "$EVIDENCE_DIR/runtime-image.txt"
    docker run --rm --network none "$CANDIDATE_IMAGE" python /usr/share/pcap-hunter/verify_runtime.py \
        --wolfi-pin "$WOLFI_TOOLCHAIN_ID" > "$EVIDENCE_DIR/native-runtime.json"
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
    # native-runtime.json is written by the verifier copy inside the candidate.
    # Check on the host, with this checkout's code, that it names the pin this
    # job resolved. An image whose verifier ignores --wolfi-pin (an older or
    # replaced copy) then fails here. CI and release set WOLFI_TOOLCHAIN_ID;
    # a local run without it skips only this comparison.
    if [ -n "${WOLFI_TOOLCHAIN_ID:-}" ]; then
        python3 - "$EVIDENCE_DIR/native-runtime.json" "$WOLFI_TOOLCHAIN_ID" <<'PY'
import json
import re
import sys

path, pin = sys.argv[1], sys.argv[2]
if not re.fullmatch(r"[0-9a-f]{64}", pin):
    sys.exit("ci_native_acceptance.sh: WOLFI_TOOLCHAIN_ID must be a 64-character sha256")
with open(path, encoding="utf-8") as handle:
    snapshot = json.load(handle).get("wolfi_snapshot")
if not isinstance(snapshot, dict):
    sys.exit("ci_native_acceptance.sh: native-runtime.json has no wolfi_snapshot record")
for key in ("build_pin", "toolchain_id"):
    if snapshot.get(key) != pin:
        sys.exit(f"ci_native_acceptance.sh: native-runtime.json wolfi_snapshot.{key} is {snapshot.get(key)!r}, expected {pin}")
PY
    fi
    python3 -c 'import json, sys; assert json.load(open(sys.argv[1], encoding="utf-8"))["bomFormat"] == "CycloneDX"' \
        "$EVIDENCE_DIR/sbom.json"
    # actions/attest accepts a JSON SBOM up to 16 MiB. Measure with a checked
    # command: a pipeline's last stage would hide a failing `wc`.
    sbom_bytes_file=$(mktemp) || exit 1
    set +e
    wc -c < "$EVIDENCE_DIR/sbom.json" > "$sbom_bytes_file"
    status=$?
    set -e
    if [ "$status" -ne 0 ]; then
        printf 'ci_native_acceptance.sh: failed to measure SBOM size\n' >&2
        rm -f "$sbom_bytes_file"
        exit "$status"
    fi
    sbom_bytes=$(awk 'NR == 1 { print $1; exit }' "$sbom_bytes_file")
    status=$?
    rm -f "$sbom_bytes_file"
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    case $sbom_bytes in
        ''|*[!0-9]*)
            printf 'ci_native_acceptance.sh: invalid SBOM size\n' >&2
            exit 1
            ;;
    esac
    if [ "$sbom_bytes" -gt 16777216 ]; then
        printf 'ci_native_acceptance.sh: SBOM is %s bytes, over the 16 MiB attestation cap\n' "$sbom_bytes" >&2
        exit 1
    fi
}

if [ "$#" -ne 1 ]; then
    printf 'usage: %s <subcommand>\n' "$0" >&2
    exit 2
fi

case "$1" in
    resolve-wolfi-toolchain) cmd_resolve_wolfi_toolchain ;;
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
