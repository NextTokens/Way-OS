#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host check: the audit verifier (tests/way-audit/verify) names every audit kind and every
# REFUSE_WATCH argument the kernel header defines, and prints refusals with the names the
# kernel records. Builds and runs an ordinary program in a private directory; nothing runs as
# root and no device is opened.
#
# Usage: sh tests/way-audit/host/names.sh
#   WL_KERNEL_SRC   kernel tree whose include/uapi/linux/way.h is checked (default linux/)
#   WL_TEST_OUT     private directory (default local/tmp/way-audit/names)
# Passes when the last line is "names: PASS".
set -eu

WL=$(cd -- "${0%"${0##*/}"}../../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE="$WL/tests/way-audit"
SRC="${WL_KERNEL_SRC:-$WL/linux}"
OUT="${WL_TEST_OUT:-$WL/local/tmp/way-audit/names}"
HEADER="$SRC/include/uapi/linux/way.h"
fail() { echo "names: $*"; echo "names: FAIL"; exit 1; }
[ -f "$HEADER" ] || fail "no $HEADER (set WL_KERNEL_SRC)"

rm -rf "$OUT"
mkdir -p "$OUT/include/linux"
TMPDIR=$OUT
export TMPDIR
cp "$HEADER" "$SRC/include/uapi/linux/lsm.h" "$OUT/include/linux/"

# Kinds are the WAY_AUDIT_ values written in hexadecimal; WATCH arguments are WAY_AUDIT_WATCH_.
awk '$1 == "#define" && $2 ~ /^WAY_AUDIT_[A-Z_]+$/ && $3 ~ /^0x[0-9a-fA-F]+$/ {
        printf "\t{ %s, \"%s\" },\n", $2, $2 }' "$HEADER" > "$OUT/kinds.inc"
awk '$1 == "#define" && $2 ~ /^WAY_AUDIT_WATCH_[A-Z_]+$/ && $3 ~ /^[0-9]+$/ {
        printf "\t{ %s, \"%s\" },\n", $2, $2 }' "$HEADER" > "$OUT/watch.inc"
[ -s "$OUT/kinds.inc" ] || fail "no kinds found in $HEADER"
[ -s "$OUT/watch.inc" ] || fail "no WATCH arguments found in $HEADER"

LIBRARY=$(ls "$HERE"/verify/*.c | grep -v way_audit_verify.c)
# shellcheck disable=SC2086
gcc -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -Wno-unused-parameter \
    -I "$OUT/include" -I "$HERE/verify" -I "$OUT" \
    -o "$OUT/names" "$HERE/host/names.c" $LIBRARY
"$OUT/names" > "$OUT/names.out" 2>&1 || { cat "$OUT/names.out"; fail "a value has no name of its own"; }
cat "$OUT/names.out"

# The refusal lines print the argument's name and the kernel's words for the interface.
expect() {
    grep -q -- "$1" "$OUT/names.out" || fail "the dump has no line matching: $1"
}
# One refusal line per WATCH argument the header defines, each with its own name.
lines=$(grep -c ' refuse-watch .* arg=[0-9]* watch=[a-z-]* name=fanotify$' "$OUT/names.out" || true)
[ "$lines" -eq "$(($(wc -l < "$OUT/watch.inc") + 1))" ] ||
    fail "$lines refuse-watch lines for $(wc -l < "$OUT/watch.inc") arguments and one undefined"
grep -q 'WAY_AUDIT_WATCH_READ' "$OUT/watch.inc" && {
    expect " refuse-watch .* arg=5 watch=read name=fanotify\$"
    expect " refuse-watch .* arg=6 watch=response name=fanotify\$"
    expect " refuse-watch .* arg=7 watch=unmark name=fanotify\$"
}
expect " refuse-watch .* arg=4 watch=group name=fanotify\$"
expect " refuse-watch .* watch=unknown name=fanotify\$"
expect " refuse-kernel .* arg=0 name=io_uring credentials\$"
expect " refuse-trace .* arg=0 name=perf read\$"
expect " refuse-trace .* arg=0 name=perf write\$"
echo "names: $(wc -l < "$OUT/kinds.inc") kinds and $(wc -l < "$OUT/watch.inc") WATCH arguments of $HEADER named"
echo "names: PASS"
