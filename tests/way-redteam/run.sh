#!/bin/sh
# Red-team attack battery against the Way governance core, in a guest.
#
# Usage:
#   sh tests/way-redteam/run.sh normal   attacks on the standard dev kernel
#   sh tests/way-redteam/run.sh debug    attacks on the debug kernel
#   sh tests/way-redteam/run.sh suites   the existing lsm/audit/consent suites
#                                       against this unit's normal kernel
#
# The kernel is built separately (the integration gate may forbid building):
#   export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
#   WL_KERNEL_SRC=$PWD/linux WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam \
#   WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-lsm.config \
#     $PWD/kernel/configs/way-consent.config $PWD/kernel/configs/way-store.config \
#     $PWD/kernel/configs/way-sak.config $PWD/tests/way-redteam/kernel.config" \
#   WL_JOBS=8 sh tools/build-kernel.sh dev
# For the debug kernel insert $PWD/kernel/configs/way-debug.config before the
# test fragment and use WL_KERNEL_OUT=.../kernel-way-redteam-debug.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE=${1:-normal}
case "$MODE" in
normal) DEFAULT=kernel-way-redteam ;;
debug)  DEFAULT=kernel-way-redteam-debug ;;
suites) DEFAULT=kernel-way-redteam ;;
esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=${WL_RT_SCRATCH:-$WL/local/tmp/way-redteam}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/$DEFAULT}
export WL_KERNEL_OUT
PAYLOAD=$(sh "$WL/tests/way-redteam/build.sh")
case "$MODE" in
normal|debug)
    NAME=${WL_RT_NAME:-way-redteam-$MODE}
    cp "$WL/tests/way-redteam/test.sh" "$PAYLOAD/"
    rm -f "$PAYLOAD/rt"
    for module in drivers/way/engine/way_engine.ko drivers/way/decide/way_decide.ko \
                  drivers/way/engine/way_engine_test.ko; do
        [ -f "$WL_KERNEL_OUT/$module" ] && cp "$WL_KERNEL_OUT/$module" "$PAYLOAD/"
    done
    WL_GUEST_PAYLOAD="$PAYLOAD" \
    WL_GUEST_MODULES=none \
        sh "$WL/tools/mk-initramfs.sh" "$NAME"
    WL_VM_SECONDS=300 WL_VM_MEMORY=2048 sh "$WL/tools/run-vm.sh" "$NAME"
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
