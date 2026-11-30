#!/bin/sh
# Confirm the Wolfi APKINDEX matches the snapshot id baked into this build.
# "unpinned" skips the check so a local `docker build` still works. CI passes
# the sha256 from `sh scripts/ci_native_acceptance.sh resolve-wolfi-toolchain`
# on every native build, which makes BuildKit treat that snapshot as part of
# the layer key. A cache hit then cannot reuse binaries built against an older
# Wolfi index.
# Usage: verify_wolfi_toolchain.sh <toolchain-id> <apk-arch>
set -eu

toolchain_id=${1:-}
apk_arch=${2:-}

if [ "$toolchain_id" = "unpinned" ]; then
    exit 0
fi

printf '%s' "$toolchain_id" | awk 'BEGIN { ok = 0 } { if (length($0) == 64 && $0 !~ /[^0-9a-f]/) ok = 1 } END { exit ok ? 0 : 1 }'
status=$?
if [ "$status" -ne 0 ]; then
    printf 'verify_wolfi_toolchain: expected a 64-character sha256 or "unpinned"\n' >&2
    exit 1
fi

case $apk_arch in
    x86_64|aarch64) ;;
    *)
        printf 'verify_wolfi_toolchain: unsupported apk arch %s\n' "$apk_arch" >&2
        exit 1
        ;;
esac

snapshot=${WOLFI_APKINDEX_FILE:-}
cleanup_snapshot=0
remove_curl=0
if [ -z "$snapshot" ]; then
    if ! command -v curl >/dev/null 2>&1; then
        apk add --no-cache --virtual .wolfi-toolchain-curl curl
        remove_curl=1
    fi
    snapshot=$(mktemp) || exit 1
    cleanup_snapshot=1
    curl -fsSL "https://packages.wolfi.dev/os/${apk_arch}/APKINDEX.tar.gz" -o "$snapshot"
    status=$?
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
fi

if [ ! -s "$snapshot" ]; then
    printf 'verify_wolfi_toolchain: Wolfi APKINDEX snapshot is missing or empty\n' >&2
    exit 1
fi

hash_out=$(mktemp) || exit 1
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$snapshot" > "$hash_out"
    status=$?
elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$snapshot" > "$hash_out"
    status=$?
else
    printf 'verify_wolfi_toolchain: sha256sum or shasum is required\n' >&2
    exit 1
fi
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
got=$(awk 'NR == 1 { print $1; exit }' "$hash_out")
status=$?
rm -f "$hash_out"
if [ "$cleanup_snapshot" -eq 1 ]; then
    rm -f "$snapshot"
fi
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
if [ "$remove_curl" -eq 1 ]; then
    apk del .wolfi-toolchain-curl
fi
if [ "$got" != "$toolchain_id" ]; then
    printf 'verify_wolfi_toolchain: APKINDEX sha256 %s does not match snapshot %s\n' "$got" "$toolchain_id" >&2
    exit 1
fi
