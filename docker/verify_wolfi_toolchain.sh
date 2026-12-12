#!/bin/sh
# Confirm the Wolfi APKINDEX captured for this build matches the snapshot id.
# "unpinned" skips the check so a local `docker build` still works.
#
# Pinned builds hash the index file captured once at the start. They do not
# download the live index again. Wolfi republishes that file many times a day;
# a later download would fail a long build even though every package was
# already resolved against the original signed snapshot.
#
# The file is WOLFI_APKINDEX_FILE when set, otherwise the snapshot directory
# written by fetch_wolfi_snapshot.sh. CI passes the sha256 from
# `sh scripts/ci_native_acceptance.sh resolve-wolfi-toolchain`, which makes
# BuildKit treat that snapshot as part of the layer key. A cache hit then
# cannot reuse binaries built against another Wolfi index.
# Usage: verify_wolfi_toolchain.sh <toolchain-id> <apk-arch>
set -eu

toolchain_id=${1:-}
apk_arch=${2:-}

if [ "$toolchain_id" = "unpinned" ]; then
    exit 0
fi

# A failing pipeline must reach the message below, not stop the script under set -e.
status=0
printf '%s' "$toolchain_id" | awk 'BEGIN { ok = 0 } { if (NR == 1 && length($0) == 64 && $0 !~ /[^0-9a-f]/) ok = 1 } END { exit (ok && NR == 1) ? 0 : 1 }' || status=$?
if [ "$status" -ne 0 ]; then
    printf 'verify_wolfi_toolchain: expected a 64-character sha256 or "unpinned"\n' >&2
    exit 1
fi

# BuildKit's TARGETARCH names (amd64, arm64) map to the apk arch names.
# This script only needs the arch to find a pinned snapshot, and it returns
# early for "unpinned" above. The arch gate in every mode is
# fetch_wolfi_snapshot.sh, which checks the value against apk --print-arch.
case $apk_arch in
    x86_64|amd64) apk_arch=x86_64 ;;
    aarch64|arm64) apk_arch=aarch64 ;;
    *)
        printf 'verify_wolfi_toolchain: unsupported apk arch %s\n' "$apk_arch" >&2
        exit 1
        ;;
esac

if [ -n "${WOLFI_APKINDEX_FILE:-}" ]; then
    snapshot=$WOLFI_APKINDEX_FILE
elif [ -s "/usr/local/wolfi-snapshot/${apk_arch}/APKINDEX.tar.gz" ]; then
    snapshot=/usr/local/wolfi-snapshot/${apk_arch}/APKINDEX.tar.gz
elif [ -s "/wolfi-snapshot/${apk_arch}/APKINDEX.tar.gz" ]; then
    snapshot=/wolfi-snapshot/${apk_arch}/APKINDEX.tar.gz
else
    printf 'verify_wolfi_toolchain: pinned Wolfi snapshot is missing; refusing to download the live index\n' >&2
    exit 1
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
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
if [ "$got" != "$toolchain_id" ]; then
    printf 'verify_wolfi_toolchain: APKINDEX sha256 %s does not match snapshot %s\n' "$got" "$toolchain_id" >&2
    exit 1
fi
