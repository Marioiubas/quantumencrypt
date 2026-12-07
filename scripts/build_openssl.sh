#!/usr/bin/env bash
# Build the pinned OpenSSL 3.5 LTS release for the interoperability tests
# (crates/aegisq-bench/tests/interop_openssl.rs). It is a test peer only:
# AegisQ never links to it.
#
#   scripts/build_openssl.sh            build (or reuse) and print the prefix
#   export AEGISQ_OPENSSL35="$(scripts/build_openssl.sh)/bin/openssl"
#
# The version and the tarball's SHA-256 are pinned in tools/interop/PINS.toml.
# The tarball is downloaded from the OpenSSL GitHub release and its SHA-256
# is checked before anything is extracted; a mismatch stops the script.
#
# Environment:
#   AEGISQ_OPENSSL35_PREFIX   install prefix (default ~/.cache/aegisq/openssl-3.5).
#                             The script only replaces a prefix that is empty
#                             or holds an earlier build of its own.
#   AEGISQ_OPENSSL35_PINS     pins file (default tools/interop/PINS.toml)
#   AEGISQ_OPENSSL35_TARBALL  use this local tarball instead of downloading
#                             (still checked against the pinned SHA-256)
#
# The build is configured with no-docs and no-tests, an rpath to its own
# lib/, and OPENSSLDIR under the prefix. Every run of the result uses an
# explicit PATH, LD_LIBRARY_PATH, OPENSSL_CONF and OPENSSL_MODULES, and the
# script checks that `openssl version` reports the pinned 3.5.x, so a system
# OpenSSL cannot be picked up in its place.
#
# Output: the prefix on stdout (one line); progress and errors on stderr.
# Exit status: 0 when the pinned build is installed and checked.

set -euo pipefail

usage() { sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; }
fail() { echo "build_openssl: error: $*" >&2; exit 1; }
say() { echo "build_openssl: $*" >&2; }

for arg in "$@"; do
    case "$arg" in
        -h | --help) usage; exit 0 ;;
        *) echo "build_openssl: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

root=$(cd "$(dirname "$0")/.." && pwd)
pins=${AEGISQ_OPENSSL35_PINS:-$root/tools/interop/PINS.toml}
prefix=${AEGISQ_OPENSSL35_PREFIX:-$HOME/.cache/aegisq/openssl-3.5}
[ -f "$pins" ] || fail "pins file not found: $pins"

# `key = "value"` from the [openssl] table of the pins file.
pin() {
    awk -v key="$1" '
        /^[[:space:]]*\[/ { in_table = ($0 ~ /^[[:space:]]*\[openssl\][[:space:]]*$/); next }
        in_table && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" {
            sub(/^[^=]*=[[:space:]]*"/, ""); sub(/"[[:space:]]*(#.*)?$/, ""); print; exit
        }' "$pins"
}

version=$(pin version)
sha256=$(pin sha256)
[[ "$version" =~ ^3\.5\.[0-9]+$ ]] || fail "pinned version '$version' is not an OpenSSL 3.5.x release"
[[ "$sha256" =~ ^[0-9a-f]{64}$ ]] || fail "pinned sha256 must be 64 lowercase hex digits, got '$sha256'"
url="https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"
stamp="openssl $version $sha256"

case "$prefix" in
    /*) ;;
    *) prefix="$(pwd)/$prefix" ;;
esac

# Run the installed openssl with nothing inherited from the caller.
run_openssl() {
    env -i PATH="$prefix/bin" LD_LIBRARY_PATH="$prefix/lib" OPENSSL_CONF="$prefix/ssl/openssl.cnf" \
        OPENSSL_MODULES="$prefix/lib/ossl-modules" "$prefix/bin/openssl" "$@"
}

# The installed build reports exactly the pinned version, for the binary and
# for the library it loaded ("(Library: ...)"), and its OPENSSLDIR is ours.
check_install() {
    local reported dir
    [ -x "$prefix/bin/openssl" ] || return 1
    reported=$(run_openssl version) || return 1
    dir=$(run_openssl version -d) || return 1
    if [[ "$reported" != "OpenSSL $version "* || "$dir" != "OPENSSLDIR: \"$prefix/ssl\"" ]] ||
        [[ "$reported" == *Library:* && "$reported" != *"(Library: OpenSSL $version "* ]]; then
        say "installed build reports '$reported', $dir"
        return 1
    fi
}

# Reuse an earlier build of the same pin.
if [ -f "$prefix/.aegisq-openssl35" ] && [ "$(cat "$prefix/.aegisq-openssl35")" = "$stamp" ] && check_install; then
    say "reusing OpenSSL $version in $prefix"
    echo "$prefix"
    exit 0
fi

# Never delete a directory this script did not create.
if [ -e "$prefix" ] && [ ! -f "$prefix/.aegisq-openssl35" ] && [ -n "$(ls -A "$prefix" 2>/dev/null)" ]; then
    fail "$prefix exists and is not an AegisQ OpenSSL build; set AEGISQ_OPENSSL35_PREFIX to an empty or new directory"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tarball=${AEGISQ_OPENSSL35_TARBALL:-}
if [ -z "$tarball" ]; then
    say "downloading $url"
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$work/openssl.tar.gz" "$url"
    tarball="$work/openssl.tar.gz"
fi
[ -f "$tarball" ] || fail "tarball not found: $tarball"

actual=$(sha256sum "$tarball" | cut -d' ' -f1)
if [ "$actual" != "$sha256" ]; then
    fail "SHA-256 mismatch for $(basename "$tarball"): pinned $sha256, got $actual; refusing to extract"
fi
say "SHA-256 ok ($sha256)"

say "extracting"
mkdir "$work/src"
tar -xzf "$tarball" -C "$work/src" --no-same-owner --no-same-permissions
src="$work/src/openssl-$version"
[ -x "$src/Configure" ] || fail "no Configure in openssl-$version/ of the tarball"

rm -rf "$prefix"
mkdir -p "$prefix"
# Marks the prefix as this script's from the start, so a failed build can be
# replaced by the next run.
echo "incomplete $stamp" >"$prefix/.aegisq-openssl35"
say "building OpenSSL $version into $prefix"
(
    cd "$src"
    ./Configure --prefix="$prefix" --openssldir="$prefix/ssl" --libdir=lib \
        no-docs no-tests "-Wl,-rpath,$prefix/lib" >&2
    make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" >&2
    make install_sw install_ssldirs >&2
)
check_install || fail "the build in $prefix does not report OpenSSL $version"
echo "$stamp" >"$prefix/.aegisq-openssl35"
say "installed $(run_openssl version)"
echo "$prefix"
