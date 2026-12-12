#!/bin/sh
# Local Wolfi snapshot resolution and native-image evidence checks.
# Kept strictly POSIX sh so it runs identically on Ubuntu, Wolfi, and macOS hosts.
set -eu

EVIDENCE_DIR="${EVIDENCE_DIR:-.ci-evidence}"
CANDIDATE_IMAGE="${CANDIDATE_IMAGE:-pcap-hunter:candidate}"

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

cmd_verify_runtime() {
    require_env PLATFORM
    require_env WOLFI_TOOLCHAIN_ID
    # This check requires an explicit snapshot pin for the candidate image.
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
    # replaced copy) then fails here. Set WOLFI_TOOLCHAIN_ID to require a matching pin;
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
    verify-runtime) cmd_verify_runtime ;;
    require-evidence) cmd_require_evidence ;;
    *)
        printf 'ci_native_acceptance.sh: unknown subcommand: %s\n' "$1" >&2
        exit 2
        ;;
esac
