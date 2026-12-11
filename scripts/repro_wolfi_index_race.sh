#!/bin/sh
# Show the Wolfi index race: a second download of the live APKINDEX no longer
# matches the pin, while the captured snapshot still does.
#
# The optional argument is a pre-fix verifier (the ec7c2c3 script). Without it,
# the legacy half re-downloads through curl the way that script did.
# Usage: repro_wolfi_index_race.sh [old-verify-script]
set -eu

old_verify=${1:-}
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
new_verify=$root/docker/verify_wolfi_toolchain.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

body_a=$work/index-a
body_b=$work/index-b
printf 'wolfi-index-snapshot-a\n' > "$body_a"
printf 'wolfi-index-snapshot-b\n' > "$body_b"
hash_out=$(mktemp)
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$body_a" > "$hash_out"
elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$body_a" > "$hash_out"
else
    printf 'repro_wolfi_index_race: sha256sum or shasum is required\n' >&2
    exit 1
fi
pin=$(awk 'NR == 1 { print $1; exit }' "$hash_out")
rm -f "$hash_out"

count=$work/curl-count
printf '0\n' > "$count"
curl_bin=$work/bin
mkdir -p "$curl_bin"
cat > "$curl_bin/curl" <<EOF
#!/bin/sh
out=
while [ \$# -gt 0 ]; do
    case \$1 in
        -o)
            out=\$2
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done
n=\$(cat "$count")
printf '%s\\n' \$((n + 1)) > "$count"
if [ "\$n" -eq 0 ]; then
    cat "$body_a" > "\$out"
else
    cat "$body_b" > "\$out"
fi
EOF
chmod 755 "$curl_bin/curl"

legacy_download_check() {
    snapshot=$(mktemp)
    PATH="$curl_bin:$PATH" curl -fsSL "https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz" -o "$snapshot"
    hash_out=$(mktemp)
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$snapshot" > "$hash_out"
    else
        shasum -a 256 "$snapshot" > "$hash_out"
    fi
    got=$(awk 'NR == 1 { print $1; exit }' "$hash_out")
    rm -f "$hash_out" "$snapshot"
    if [ "$got" != "$pin" ]; then
        printf 'verify_wolfi_toolchain: APKINDEX sha256 %s does not match snapshot %s\n' "$got" "$pin" >&2
        return 1
    fi
}

printf '0\n' > "$count"
if [ -n "$old_verify" ]; then
    if ! PATH="$curl_bin:$PATH" sh "$old_verify" "$pin" x86_64; then
        printf 'repro_wolfi_index_race: legacy verifier rejected the first index\n' >&2
        exit 1
    fi
    if PATH="$curl_bin:$PATH" sh "$old_verify" "$pin" x86_64; then
        printf 'repro_wolfi_index_race: legacy verifier accepted a moved index\n' >&2
        exit 1
    fi
else
    if ! legacy_download_check; then
        printf 'repro_wolfi_index_race: legacy download rejected the first index\n' >&2
        exit 1
    fi
    if legacy_download_check; then
        printf 'repro_wolfi_index_race: legacy download accepted a moved index\n' >&2
        exit 1
    fi
fi
printf 'legacy-second: fail\n'

unused=$work/unused-curl-count
printf '0\n' > "$unused"
cat > "$curl_bin/curl" <<EOF
#!/bin/sh
n=\$(cat "$unused")
printf '%s\\n' \$((n + 1)) > "$unused"
printf 'repro curl must not run\n' >&2
exit 99
EOF
chmod 755 "$curl_bin/curl"
if ! PATH="$curl_bin:$PATH" WOLFI_APKINDEX_FILE="$body_a" sh "$new_verify" "$pin" x86_64; then
    printf 'repro_wolfi_index_race: pinned snapshot was rejected\n' >&2
    exit 1
fi
if [ "$(cat "$unused")" != 0 ]; then
    printf 'repro_wolfi_index_race: pinned verify downloaded the live index\n' >&2
    exit 1
fi
if PATH="$curl_bin:$PATH" sh "$new_verify" "$pin" x86_64; then
    printf 'repro_wolfi_index_race: missing snapshot was accepted\n' >&2
    exit 1
fi
printf 'pinned-snapshot: pass\n'
