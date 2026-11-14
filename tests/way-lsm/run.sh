#!/bin/sh
# Build the payload, pack it into an initramfs of its own and boot the guest.
#
# Usage: sh tests/way-lsm/run.sh [normal|kunit]
# Takes the variables of build.sh. Passes when tools/run-vm.sh prints PASS.
# The initramfs is named way-lsm (or way-lsm-test), so it does not replace
# the development guest's.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-lsm ;;
kunit)  NAME=way-lsm-test ;;
*) echo "run: mode must be normal or kunit" >&2; exit 2 ;;
esac
WL_KERNEL_OUT="${WL_KERNEL_OUT:-$WL/local/build/kernel-$NAME}"
export WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-lsm/build.sh" "$MODE")
# The guest's init loads every module it is given; the test loads its own.
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
sh "$WL/tools/run-vm.sh" "$NAME"
