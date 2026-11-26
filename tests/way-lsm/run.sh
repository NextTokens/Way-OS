#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the payload, pack it into an initramfs of its own and boot the guest.
#
# Usage: sh tests/way-lsm/run.sh [normal|kunit|off|routes]
#   normal  the guest tests on the normal image
#   kunit   the KUnit suites and the guest tests on the test build
#   off     the normal image booted without "way" in its LSM list
#   routes  the route tests alone on the red-team kernel, which builds
#           kexec_file_load and fanotify (the normal image has neither)
# Takes the variables of build.sh; without WL_KERNEL_OUT it boots the dev variant
# (lsm-test for kunit, redteam for routes) of kernel/variants.conf, built by
# tools/kernel-variant.sh. Passes when tools/run-vm.sh prints PASS and the console holds the
# guest's own lines for the mode (test.sh, guest/main.c; tools/instance/guest-lines.sh).
# The initramfs has a name of its own, so the development guest's stays.
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-lsm;      VARIANT=dev ;;
kunit)  NAME=way-lsm-test; VARIANT=lsm-test ;;
off)    NAME=way-lsm-off;  VARIANT=dev
        WL_VM_APPEND="lsm=landlock,yama,ipe,bpf ${WL_VM_APPEND:-}"
        export WL_VM_APPEND ;;
routes) NAME=way-lsm-routes; VARIANT=redteam ;;
*) echo "run: mode must be normal, kunit, off or routes" >&2; exit 2 ;;
esac
. "$WL/tools/kernel-out.sh"
kernel_out "$VARIANT"
export WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-lsm/build.sh" "$MODE")
# The guest's init loads every module it is given; the test loads its own.
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
case "$MODE" in
normal) want='WAY-LSMTEST ok no_test_code_in_image
WAY-LSMTEST [1-9][0-9]* tests, 0 failed' ;;
kunit) want='WAY-LSMTEST ok kunit_suite_way
WAY-LSMTEST ok kunit_suite_way_audit_limit
WAY-LSMTEST [1-9][0-9]* tests, 0 failed' ;;
routes) want='WAY-LSMTEST [1-9][0-9]* tests, 0 failed' ;;
off) want='WAY-LSMTEST ok module_off_is_absent' ;;
esac
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-lsm INSTANCE_FAILED='WAY-LSMTEST FAILED'
vm_boot "$NAME" "$NAME" "$want"
printf 'way-lsm: PASS %s (%s)\n' "$MODE" "$vm_console"
