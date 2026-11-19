#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the payload, pack it into an initramfs of its own and boot the guest.
#
# Usage: sh tests/way-audit/run.sh [normal|tamper|notpm]
#   normal  the normal image with a TPM: everything but tampering
#   tamper  the test image, which can damage its own records, with a TPM
#   notpm   the normal image without a TPM: the chain works, unanchored
# Takes the variables of build.sh, and WL_KERNEL_OUT for the kernel's build
# directory (default: the audit variant of kernel/variants.conf, or audit-test
# for tamper, built by tools/kernel-variant.sh). Passes when tools/run-vm.sh prints PASS. The initramfs has a
# name of its own, so nobody else's is replaced.
#
# The TPM is an emulator that runs inside the guest (see build.sh and
# test.sh), so the guest is started without one.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-audit;       VARIANT=audit ;;
tamper) NAME=way-audit-test;  VARIANT=audit-test ;;
notpm)  NAME=way-audit-notpm; VARIANT=audit ;;
*) echo "run: mode must be normal, tamper or notpm" >&2; exit 2 ;;
esac
. "$WL/tools/kernel-out.sh"
kernel_out "$VARIANT"
export WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-audit/build.sh" "$MODE")
# The tests need no module; the guest's init would load any it is given.
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
sh "$WL/tools/run-vm.sh" "$NAME"
