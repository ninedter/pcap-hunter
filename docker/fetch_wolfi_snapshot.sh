#!/bin/sh
# Capture one signature-checked Wolfi APKINDEX and every package this image
# installs, then stop consulting the live index.
#
# `apk add` downloads the live APKINDEX on every invocation. Wolfi publishes
# that file many times a day, so a pin checked at the start of a long Zeek
# build does not describe the index a later stage resolves. This script
# downloads the index once, checks its sha256 when a pin is set, and lets apk
# verify the embedded signature. Package names and version constraints are
# solved against that cached index. `apk fetch` then downloads those exact
# packages and checks their index checksums. The cache max-age is long enough
# that fetch does not refresh the index; the script still refuses to continue
# if the cached index bytes change.
#
# Later stages install with `apk --no-network` from the directory written
# here. "unpinned" records whichever index was current at the start so a
# local build still finishes if Wolfi publishes mid-build.
#
# Usage:
#   fetch_wolfi_snapshot.sh words <package-dir> <group>   (exits 1 if the group is missing or empty)
#   fetch_wolfi_snapshot.sh fetch <toolchain-id> <apk-arch> <dest-dir> <package-dir>
#   <apk-arch> is x86_64 or aarch64; the Docker names amd64 and arm64 map to them.
set -eu

WOLFI_KEY_SHA256=f0031424cf46f7db780ce63a45f0fd6aa6f85f601e6bb3b7a91fe3d4d5b7d2cc
WOLFI_REPOSITORY=https://packages.wolfi.dev/os

usage() {
    printf 'usage: fetch_wolfi_snapshot.sh words <package-dir> <group>\n' >&2
    printf '       fetch_wolfi_snapshot.sh fetch <toolchain-id> <apk-arch> <dest-dir> <package-dir>\n' >&2
}

digest_file() {
    file=$1
    hash_out=$(mktemp) || exit 1
    set +e
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" > "$hash_out"
        status=$?
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" > "$hash_out"
        status=$?
    else
        set -e
        printf 'fetch_wolfi_snapshot: sha256sum or shasum is required\n' >&2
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
        printf 'fetch_wolfi_snapshot: hash utility returned an invalid digest\n' >&2
        exit 1
    fi
}

print_specs() {
    # One package spec per line. Surrounding spaces, tabs and a trailing CR are
    # trimmed; blank lines and comments are skipped. A spec may hold only the
    # characters apk names, provides and constraints use, so it cannot split
    # into several words, collapse into nothing or glob when a stage expands it
    # unquoted. It must start with a letter or digit, as every package and
    # provide name does, so a line such as --no-network or --virtual is never
    # read as an apk option. Every apk call also ends its options with --.
    file=$1
    if [ ! -f "$file" ]; then
        printf 'fetch_wolfi_snapshot: package group is missing: %s\n' "$file" >&2
        exit 1
    fi
    awk -v file="$file" '
        {
            sub(/\r$/, "")
            sub(/^[ \t]+/, "")
            sub(/[ \t]+$/, "")
        }
        $0 == "" || $0 ~ /^#/ { next }
        $0 ~ /[^A-Za-z0-9._+:<>=~-]/ || $0 !~ /^[A-Za-z0-9]/ {
            printf "fetch_wolfi_snapshot: invalid package spec in %s: %s\n", file, $0 > "/dev/stderr"
            bad = 1
            exit
        }
        { specs[++n] = $0 }
        END {
            # Print nothing unless every line is valid.
            if (bad) exit 1
            for (i = 1; i <= n; i++) print specs[i]
        }
    ' "$file"
}

spec_name() {
    # apk fetch accepts names and provides, not version constraints.
    printf '%s' "$1" | awk '
        {
            s = $0
            if (match(s, />=|<=|~=|~|>|<|=/)) {
                s = substr(s, 1, RSTART - 1)
            }
            printf "%s\n", s
        }
    '
}

cmd_words() {
    package_dir=$1
    group=$2
    case $group in
        ''|*[!A-Za-z0-9-]*)
            printf 'fetch_wolfi_snapshot: invalid package group %s\n' "$group" >&2
            exit 2
            ;;
    esac
    # A Dockerfile stage installs exactly these words. Print nothing and exit
    # non-zero when the group is missing, holds an invalid spec, or has no
    # packages once comments and whitespace are removed, so the stage cannot
    # run `apk add` with no arguments and still succeed.
    # Check the status explicitly: busybox sh does not apply set -e inside a
    # function that runs in a command substitution, as cmd_fetch calls it.
    specs=$(print_specs "$package_dir/$group.txt") || exit 1
    if [ -z "$specs" ]; then
        printf 'fetch_wolfi_snapshot: package group is empty: %s\n' "$package_dir/$group.txt" >&2
        exit 1
    fi
    printf '%s\n' "$specs"
}

cmd_fetch() {
    toolchain_id=$1
    apk_arch=$2
    dest=$3
    package_dir=$4

    # A local build passes BuildKit's TARGETARCH (amd64, arm64); CI passes the
    # apk name. Either way the result must match the container's own arch.
    case $apk_arch in
        x86_64|amd64) apk_arch=x86_64 ;;
        aarch64|arm64) apk_arch=aarch64 ;;
        *)
            printf 'fetch_wolfi_snapshot: unsupported apk arch %s\n' "$apk_arch" >&2
            exit 1
            ;;
    esac
    running=$(apk --print-arch)
    if [ "$running" != "$apk_arch" ]; then
        printf 'fetch_wolfi_snapshot: container arch %s does not match %s\n' "$running" "$apk_arch" >&2
        exit 1
    fi

    # The bootstrap set is proven installable offline below. Resolve it now,
    # before any download: a missing, empty or invalid list must stop the
    # build instead of turning the proof into `apk add` with no packages.
    bootstrap_specs=$(cmd_words "$package_dir" bootstrap) || exit 1

    if [ "$toolchain_id" != "unpinned" ]; then
        # A failing pipeline must reach the message below, not stop the script under set -e.
        status=0
        printf '%s' "$toolchain_id" | awk 'BEGIN { ok = 0 } { if (NR == 1 && length($0) == 64 && $0 !~ /[^0-9a-f]/) ok = 1 } END { exit (ok && NR == 1) ? 0 : 1 }' || status=$?
        if [ "$status" -ne 0 ]; then
            printf 'fetch_wolfi_snapshot: expected a 64-character sha256 or "unpinned"\n' >&2
            exit 1
        fi
    fi

    cache=
    out=
    proof=
    spec_file=
    name_file=
    expected=
    actual=
    sim_out=
    sim_err=
    cleanup() {
        if [ -n "${cache:-}" ]; then rm -rf "$cache"; fi
        if [ -n "${out:-}" ]; then rm -rf "$out"; fi
        if [ -n "${proof:-}" ]; then rm -rf "$proof"; fi
        if [ -n "${spec_file:-}" ]; then rm -f "$spec_file"; fi
        if [ -n "${name_file:-}" ]; then rm -f "$name_file"; fi
        if [ -n "${expected:-}" ]; then rm -f "$expected"; fi
        if [ -n "${actual:-}" ]; then rm -f "$actual"; fi
        if [ -n "${sim_out:-}" ]; then rm -f "$sim_out"; fi
        if [ -n "${sim_err:-}" ]; then rm -f "$sim_err"; fi
    }
    trap cleanup EXIT

    mkdir -p /tmp/wolfi-keys "$dest/$apk_arch"
    cp /etc/apk/keys/wolfi-signing.rsa.pub /tmp/wolfi-keys/wolfi-signing.rsa.pub
    echo "$WOLFI_KEY_SHA256  /tmp/wolfi-keys/wolfi-signing.rsa.pub" | sha256sum -c -

    cache=$(mktemp -d)
    repos=$(mktemp)
    printf '%s\n' "$WOLFI_REPOSITORY" > "$repos"
    # apk update verifies the index signature with the pinned Wolfi key and
    # stores those exact bytes in the cache. That file is the snapshot.
    apk update --keys-dir /tmp/wolfi-keys --repositories-file "$repos" --cache-dir "$cache"

    index=
    count=0
    for candidate in "$cache"/APKINDEX.*.tar.gz; do
        if [ ! -f "$candidate" ]; then
            continue
        fi
        count=$((count + 1))
        index=$candidate
    done
    if [ "$count" -ne 1 ]; then
        printf 'fetch_wolfi_snapshot: expected one cached APKINDEX, found %s\n' "$count" >&2
        exit 1
    fi
    digest_file "$index"
    if [ "$toolchain_id" != "unpinned" ] && [ "$DIGEST_HEX" != "$toolchain_id" ]; then
        printf 'fetch_wolfi_snapshot: APKINDEX sha256 %s does not match snapshot %s\n' "$DIGEST_HEX" "$toolchain_id" >&2
        exit 1
    fi
    cp "$index" "$dest/$apk_arch/APKINDEX.tar.gz"
    printf '%s\n' "$DIGEST_HEX" > "$dest/toolchain-id"
    printf 'fetch_wolfi_snapshot: captured APKINDEX %s\n' "$DIGEST_HEX" >&2

    spec_file=$(mktemp)
    name_file=$(mktemp)
    for group_file in "$package_dir"/*.txt; do
        if [ ! -f "$group_file" ]; then
            printf 'fetch_wolfi_snapshot: no package groups in %s\n' "$package_dir" >&2
            exit 1
        fi
        print_specs "$group_file" >> "$spec_file" || exit 1
    done
    if [ ! -s "$spec_file" ]; then
        printf 'fetch_wolfi_snapshot: package group list is empty\n' >&2
        exit 1
    fi
    while IFS= read -r spec || [ -n "$spec" ]; do
        [ -n "$spec" ] || continue
        spec_name "$spec" >> "$name_file"
    done < "$spec_file"
    sort -u "$name_file" -o "$name_file"

    proof=$(mktemp -d)
    mkdir -p "$proof/root"
    apk --root "$proof/root" --initdb add >/dev/null
    set --
    while IFS= read -r spec || [ -n "$spec" ]; do
        [ -n "$spec" ] || continue
        set -- "$@" "$spec"
    done < "$spec_file"
    sim_out=$(mktemp)
    sim_err=$(mktemp)
    # Packages in the remote repo are masked by --no-network, so the solver
    # may read the cached index but must be allowed to describe those files.
    # cache-max-age stops apk from replacing the index, and the hash below
    # refuses to continue if the bytes change anyway.
    if ! apk --root "$proof/root" --keys-dir /tmp/wolfi-keys --repositories-file "$repos" \
        --cache-dir "$cache" --cache-max-age 10080 \
        add --simulate -- "$@" > "$sim_out" 2> "$sim_err"; then
        cat "$sim_err" >&2
        cat "$sim_out" >&2
        exit 1
    fi
    digest_file "$index"
    if [ "$DIGEST_HEX" != "$(cat "$dest/toolchain-id")" ]; then
        printf 'fetch_wolfi_snapshot: solver refreshed the Wolfi index\n' >&2
        exit 1
    fi

    expected=$(mktemp)
    awk '
        {
            key = "Installing "
            i = index($0, key)
            if (i == 0) next
            rest = substr($0, i + length(key))
            split(rest, parts, " ")
            name = parts[1]
            ver = parts[2]
            gsub(/^\(/, "", ver)
            gsub(/\).*/, "", ver)
            if (name != "" && ver != "") print name "-" ver
        }
    ' "$sim_out" | sort -u > "$expected"
    if [ ! -s "$expected" ]; then
        printf 'fetch_wolfi_snapshot: package solver returned no packages\n' >&2
        cat "$sim_err" >&2
        exit 1
    fi

    out=$(mktemp -d)
    set --
    while IFS= read -r name || [ -n "$name" ]; do
        [ -n "$name" ] || continue
        set -- "$@" "$name"
    done < "$name_file"
    apk fetch --keys-dir /tmp/wolfi-keys --repositories-file "$repos" \
        --cache-dir "$cache" --cache-max-age 10080 \
        -R -o "$out" -- "$@"
    digest_file "$index"
    if [ "$DIGEST_HEX" != "$(cat "$dest/toolchain-id")" ]; then
        printf 'fetch_wolfi_snapshot: package fetch refreshed the Wolfi index\n' >&2
        exit 1
    fi

    actual=$(mktemp)
    for apk_file in "$out"/*.apk; do
        if [ ! -f "$apk_file" ]; then
            printf 'fetch_wolfi_snapshot: apk fetch produced no packages\n' >&2
            exit 1
        fi
        base=${apk_file##*/}
        printf '%s\n' "${base%.apk}"
    done | sort -u > "$actual"
    if ! cmp -s "$expected" "$actual"; then
        printf 'fetch_wolfi_snapshot: fetched packages do not match the pinned solver\n' >&2
        diff -u "$expected" "$actual" >&2 || true
        exit 1
    fi
    cp "$out"/*.apk "$dest/$apk_arch/"

    # Install the small root set from the local files with the network
    # disabled. apk checks those checksums against the signed index. The
    # remaining packages are checked the same way when their stage installs
    # them; doing that here would unpack the compiler into a throwaway root.
    local_repos=$(mktemp)
    printf '%s\n' "$dest" > "$local_repos"
    rm -rf "$proof/root"
    mkdir -p "$proof/root"
    # cmd_words returns one or more specs made only of apk name characters,
    # each starting with a letter or digit, so splitting them here cannot
    # produce an empty, globbed or option-only argument list.
    # shellcheck disable=SC2086
    set -- $bootstrap_specs
    if [ "$#" -eq 0 ]; then
        printf 'fetch_wolfi_snapshot: bootstrap package group is empty\n' >&2
        exit 1
    fi
    apk --root "$proof/root" --initdb --no-cache --no-network \
        --keys-dir /tmp/wolfi-keys --repositories-file "$local_repos" \
        add -- "$@"
    rm -f "$local_repos"

    {
        printf '# packages resolved from APKINDEX %s\n' "$DIGEST_HEX"
        awk '
            {
                key = "Installing "
                i = index($0, key)
                if (i == 0) next
                rest = substr($0, i + length(key))
                split(rest, parts, " ")
                name = parts[1]
                ver = parts[2]
                gsub(/^\(/, "", ver)
                gsub(/\).*/, "", ver)
                if (name != "" && ver != "") print name " " ver
            }
        ' "$sim_out" | sort -u
    } > "$dest/resolved-packages.txt"
    printf 'fetch_wolfi_snapshot: stored %s packages in %s\n' "$(wc -l < "$expected" | awk '{print $1}')" "$dest" >&2
}

if [ "$#" -lt 1 ]; then
    usage
    exit 2
fi
cmd=$1
shift
case $cmd in
    words)
        if [ "$#" -ne 2 ]; then
            usage
            exit 2
        fi
        cmd_words "$1" "$2"
        ;;
    fetch)
        if [ "$#" -ne 4 ]; then
            usage
            exit 2
        fi
        cmd_fetch "$1" "$2" "$3" "$4"
        ;;
    *)
        usage
        exit 2
        ;;
esac
