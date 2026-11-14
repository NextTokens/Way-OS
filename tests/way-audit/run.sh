#!/bin/sh
# Build the payload, pack it into an initramfs of its own and boot the guest.
#
# Usage: sh tests/way-audit/run.sh [normal|tamper|notpm]
#   normal  the normal image with a TPM: everything but tampering
#   tamper  the test image, which can damage its own records, with a TPM
#   notpm   the normal image without a TPM: the chain works, unanchored
# Takes the variables of build.sh, and WL_KERNEL_OUT for the kernel's build
# directory (default local/build/kernel-way-audit, or kernel-way-audit-test
# for tamper). Passes when tools/run-vm.sh prints PASS. The initramfs has a
# name of its own, so nobody else's is replaced.
#
# The TPM is an emulator that runs inside the guest (see build.sh and
# test.sh), so the guest is started without one.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-audit;       OUT=kernel-way-audit ;;
tamper) NAME=way-audit-test;  OUT=kernel-way-audit-test ;;
notpm)  NAME=way-audit-notpm; OUT=kernel-way-audit ;;
*) echo "run: mode must be normal, tamper or notpm" >&2; exit 2 ;;
esac
WL_KERNEL_OUT="${WL_KERNEL_OUT:-$WL/local/build/$OUT}"
export WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-audit/build.sh" "$MODE")
# The tests need no module; the guest's init would load any it is given.
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
sh "$WL/tools/run-vm.sh" "$NAME"
