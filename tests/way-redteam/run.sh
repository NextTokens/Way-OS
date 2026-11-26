#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Red-team attack battery against the Way governance core, in a guest.
#
# Usage:
#   sh tests/way-redteam/run.sh normal   attacks on the standard dev kernel
#   sh tests/way-redteam/run.sh debug    attacks on the debug kernel
#   sh tests/way-redteam/run.sh suites   the existing lsm/audit/consent suites
#                                       against this unit's normal kernel
#
# Without WL_KERNEL_OUT the kernel is the redteam variant (redteam-debug for
# debug) of kernel/variants.conf, built by tools/kernel-variant.sh when absent.
# Pass WL_KERNEL_OUT where building is not allowed (an integration gate).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
MODE=${1:-normal}
case "$MODE" in
normal) VARIANT=redteam ;;
debug)  VARIANT=redteam-debug ;;
suites) VARIANT=redteam ;;
esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=${WL_RT_SCRATCH:-$WL/local/tmp/way-redteam}
mkdir -p "$TMPDIR"
. "$WL/tools/kernel-out.sh"
kernel_out "$VARIANT"
export WL_KERNEL_OUT
PAYLOAD=$(sh "$WL/tests/way-redteam/build.sh")
case "$MODE" in
normal|debug)
    NAME=${WL_RT_NAME:-way-redteam-$MODE}
    cp "$WL/tests/way-redteam/test.sh" "$PAYLOAD/"
    rm -f "$PAYLOAD/rt"
    # Only what the booted build made (pack-modules.sh).
    . "$WL/tests/way-redteam/pack-modules.sh"
    pack_modules "$WL_KERNEL_OUT" "$PAYLOAD" drivers/way/engine/way_engine.ko \
        drivers/way/decide/way_decide.ko drivers/way/engine/way_engine_test.ko
    WL_GUEST_PAYLOAD="$PAYLOAD" \
    WL_GUEST_MODULES=none \
        sh "$WL/tools/mk-initramfs.sh" "$NAME"
    LOG="$TMPDIR/$NAME.log"
    status=0
    WL_VM_SECONDS=300 WL_VM_MEMORY=2048 sh "$WL/tools/run-vm.sh" "$NAME" > "$LOG" 2>&1 || status=$?
    cat "$LOG"
    [ "$status" -eq 0 ] || exit "$status"
    # run-vm.sh passed the log; judge.sh requires what a run that did its work prints.
    sh "$WL/tests/way-redteam/judge.sh" first "$LOG"
    ;;
suites)
    WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux} \
    WL_KERNEL_OUT=$WL_KERNEL_OUT \
        sh "$WL/tests/way-lsm/run.sh" normal
    WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux} \
    WL_KERNEL_OUT=$WL_KERNEL_OUT \
        sh "$WL/tests/way-audit/run.sh" notpm
    WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux} \
    WL_KERNEL_OUT=$WL_KERNEL_OUT \
        sh "$WL/tests/way-consent/run.sh" normal
    ;;
*) echo 'run: expected normal, debug or suites' >&2; exit 2 ;;
esac
