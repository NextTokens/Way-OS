#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boots the instance kernel (the variant with AppArmor built in) in the small
# guest, once per mode, and passes when every boot passes.
#
# Usage: sh tests/way-lsmorder/run.sh [product|default|bpffirst|all]
#   product   security=apparmor, the command line of the instance and of both
#             images: the order must be the one in tests/way-lsmorder/lsm-order
#   default   no LSM parameter: the built-in order alone must be the same
#   bpffirst  an lsm= list with bpf ahead of apparmor, as anyone may pass on
#             a command line: the audit records must still
#             carry AppArmor's subject (the kernel asks it by its ID); the
#             unnamed /proc attribute file is only reported in this mode
#   all       the three, in that order (the default)
# Takes WL_KERNEL_SRC, or WL_KERNEL_OUT for a build that exists (see
# tools/kernel-out.sh); without them it builds the instance variant of linux/.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
MODE=${1:-all}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT

boot() {
    case "$1" in
    product)  append=security=apparmor ;;
    default)  append= ;;
    # The one list in the repository with bpf ahead of apparmor, on purpose
    # (tests/way-lsmorder/order-check.py names it as its exception).
    bpffirst) append=lsm=capability,landlock,yama,ipe,way,bpf,apparmor,ima ;;
    *) echo "run: mode must be product, default, bpffirst or all" >&2; exit 2 ;;
    esac
    payload=$(sh "$WL/tests/way-lsmorder/build.sh" "$1" "${append#lsm=}")
    WL_GUEST_PAYLOAD="$payload" WL_GUEST_MODULES=none \
        sh "$WL/tools/mk-initramfs.sh" "way-lsmorder-$1"
    # test.sh's own lines: the mode it saw and its count of failed checks, none.
    vm_boot "way-lsmorder-$1" "way-lsmorder-$1" "WAY-LSMORDER mode $1
WAY-LSMORDER 0 failed" WL_VM_APPEND="$append ${WL_VM_APPEND:-}"
    printf 'way-lsmorder: PASS %s (%s)\n' "$1" "$vm_console"
}
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-lsmorder INSTANCE_FAILED='WAY-LSMORDER FAILED'

if [ "$MODE" = all ]; then
    status=0
    for mode in product default bpffirst; do
        ( boot "$mode" ) || status=1
    done
    exit "$status"
fi
boot "$MODE"
