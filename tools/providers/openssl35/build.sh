#!/usr/bin/env bash
# Build the OpenSSL 3.5 KAT harness (harness.c) against the pinned OpenSSL
# 3.5 build from `cargo xtask openssl-build`. The harness is an out-of-process
# provider for `aegisq bench kat --provider-cmd`; AegisQ never links to it.
#
#   tools/providers/openssl35/build.sh [--sanitize] [--out FILE] [PREFIX]
#
#   PREFIX       the OpenSSL 3.5 install prefix (default: $AEGISQ_OPENSSL35_PREFIX,
#                else ~/.cache/aegisq/openssl-3.5, as for cargo xtask openssl-build)
#   --out FILE   where to write the program (default: openssl35-kat, or
#                openssl35-kat-asan with --sanitize, next to this script)
#   --sanitize   build with AddressSanitizer and UndefinedBehaviorSanitizer
#                (-fsanitize=address,undefined, no recovery)
#
# The harness is compiled with -Wall -Wextra -Werror (and more), and linked
# with an rpath (DT_RPATH, which LD_LIBRARY_PATH does not override) to the
# prefix's lib/, so it loads the pinned libcrypto and never the system one.
# The harness also refuses to start on a libcrypto older than 3.5.
#
# Environment: CC (default cc).
# Output: the program's path on stdout; compiler messages on stderr.

set -euo pipefail

usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; }
fail() { echo "openssl35/build.sh: error: $*" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
sanitize=0
out=
prefix=
while [ $# -gt 0 ]; do
    case "$1" in
        --sanitize) sanitize=1 ;;
        --out)
            [ $# -ge 2 ] || fail "--out needs a file name"
            out=$2
            shift
            ;;
        -h | --help) usage; exit 0 ;;
        -*) echo "openssl35/build.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
        *)
            [ -z "$prefix" ] || fail "more than one prefix given"
            prefix=$1
            ;;
    esac
    shift
done

prefix=${prefix:-${AEGISQ_OPENSSL35_PREFIX:-$HOME/.cache/aegisq/openssl-3.5}}
[ -f "$prefix/include/openssl/opensslv.h" ] ||
    fail "no OpenSSL headers in $prefix/include (build OpenSSL 3.5 with cargo xtask openssl-build)"
# macOS names the shared library .dylib and its linker has no
# --disable-new-dtags (Mach-O records the rpath as LC_RPATH).
if [ "$(uname -s)" = Darwin ]; then
    libcrypto=libcrypto.dylib
    dtags=()
else
    libcrypto=libcrypto.so
    dtags=(-Wl,--disable-new-dtags)
fi
[ -e "$prefix/lib/$libcrypto" ] || fail "no $libcrypto in $prefix/lib"
prefix=$(cd "$prefix" && pwd)

if [ -z "$out" ]; then
    out="$here/openssl35-kat"
    [ "$sanitize" = 0 ] || out="$here/openssl35-kat-asan"
fi

flags=(-std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wstrict-prototypes -Wformat=2 -Wvla
    -Wcast-qual -Wwrite-strings -Wmissing-prototypes)
if [ "$sanitize" = 1 ]; then
    flags+=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
else
    flags+=(-O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong)
fi

# Compile to a temporary name and rename, so a failed build never leaves a
# stale program behind under the requested name.
tmp="$out.tmp.$$"
trap 'rm -f "$tmp"' EXIT
"${CC:-cc}" "${flags[@]}" -I"$prefix/include" -o "$tmp" "$here/harness.c" \
    -L"$prefix/lib" -Wl,-rpath,"$prefix/lib" ${dtags[@]+"${dtags[@]}"} -lcrypto
mv -f "$tmp" "$out"
echo "$out"
