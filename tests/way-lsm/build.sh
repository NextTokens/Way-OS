#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the guest payload for the Way security module tests: the static test
# program, the scripts it needs, and one module to try loading.
#
# Usage: sh tests/way-lsm/build.sh [normal|kunit|off|routes]
#   WL_KERNEL_SRC   kernel tree that has the module (default linux/)
#   WL_KERNEL_OUT   its build directory (default: the dev variant, lsm-test
#                   for kunit or redteam for routes, from tools/kernel-variant.sh)
#   WL_TEST_OUT     where to put the payload
#                   (default local/tmp/way-lsm/payload-<mode>)
# Prints the payload directory. tests/way-lsm/run.sh does the rest.
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE="$WL/tests/way-lsm"
MODE="${1:-normal}"
case "$MODE" in
normal|off) VARIANT=dev ;;
kunit)      VARIANT=lsm-test ;;
routes)     VARIANT=redteam ;;
*) echo "build: mode must be normal, kunit, off or routes" >&2; exit 2 ;;
esac
SRC="${WL_KERNEL_SRC:-$WL/linux}"
. "$WL/tools/kernel-out.sh"
kernel_out "$VARIANT"
OUT=$WL_KERNEL_OUT
PAYLOAD="${WL_TEST_OUT:-$WL/local/tmp/way-lsm/payload-$MODE}"
HEADERS="$WL/local/tmp/way-lsm/include"
# A real module every variant ships (product kernels have no samples): a netfilter match
# with no dependencies, no hardware and nothing to do until a rule names it.
MODULE="$OUT/net/netfilter/xt_mark.ko"

fail() { echo "build: $*" >&2; exit 1; }
[ -f "$SRC/include/uapi/linux/way.h" ] ||
    fail "no include/uapi/linux/way.h in $SRC (set WL_KERNEL_SRC)"
[ -f "$MODULE" ] || fail "no module at $MODULE (build the kernel first)"

# The program is compiled against this fork's interface, not the host's: the
# two headers that define it are put in front of the host's kernel headers.
rm -rf "$PAYLOAD" "$HEADERS"
mkdir -p "$PAYLOAD" "$HEADERS/linux"
cp "$SRC/include/uapi/linux/way.h" "$SRC/include/uapi/linux/lsm.h" "$HEADERS/linux/"

gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-parameter -pthread \
    -I "$HEADERS" -o "$PAYLOAD/way_guest" "$HERE"/guest/*.c

cp "$HERE/test.sh" "$HERE/modprobe-log.sh" "$PAYLOAD/"
cp "$MODULE" "$PAYLOAD/test_module.ko"
echo xt_mark > "$PAYLOAD/module_name"
echo "$MODE" > "$PAYLOAD/mode"
chmod 755 "$PAYLOAD" "$PAYLOAD/way_guest" "$PAYLOAD/test.sh" "$PAYLOAD/modprobe-log.sh"
chmod 644 "$PAYLOAD/test_module.ko" "$PAYLOAD/module_name" "$PAYLOAD/mode"
echo "$PAYLOAD"
