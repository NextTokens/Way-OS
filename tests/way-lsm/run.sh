#!/bin/sh
# Build the payload, pack it into an initramfs of its own and boot the guest.
#
# Usage: sh tests/way-lsm/run.sh [normal|kunit|off]
#   normal  the guest tests on the normal image
#   kunit   the KUnit suite and the guest tests on the test build
#   off     the normal image booted without "way" in its LSM list
# Takes the variables of build.sh. Passes when tools/run-vm.sh prints PASS.
# The initramfs has a name of its own, so the development guest's stays.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-lsm;      OUT=kernel-way-lsm ;;
kunit)  NAME=way-lsm-test; OUT=kernel-way-lsm-test ;;
off)    NAME=way-lsm-off;  OUT=kernel-way-lsm
        WL_VM_APPEND="lsm=landlock,yama,ipe,bpf ${WL_VM_APPEND:-}"
        export WL_VM_APPEND ;;
*) echo "run: mode must be normal, kunit or off" >&2; exit 2 ;;
esac
WL_KERNEL_OUT="${WL_KERNEL_OUT:-$WL/local/build/$OUT}"
export WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-lsm/build.sh" "$MODE")
# The guest's init loads every module it is given; the test loads its own.
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
sh "$WL/tools/run-vm.sh" "$NAME"
