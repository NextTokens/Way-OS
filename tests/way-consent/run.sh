#!/bin/sh
# Use the unit's own initramfs. No guest program is executed on the host.
# Usage: sh tests/way-consent/run.sh [normal|audit|off]
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE=${1:-normal}
case "$MODE" in
normal) VARIANT=dev ;;
audit)  VARIANT=consent-test ;;
off)    VARIANT=dev
        WL_VM_APPEND="lsm=landlock,yama,ipe,bpf ${WL_VM_APPEND:-}"
        export WL_VM_APPEND ;;
*) echo 'run: expected normal, audit or off' >&2; exit 2 ;;
esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" "$VARIANT")}
export WL_KERNEL_OUT
PAYLOAD=$(sh "$WL/tests/way-consent/build.sh" "$MODE")
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none \
    sh "$WL/tools/mk-initramfs.sh" "way-consent-$MODE"
sh "$WL/tools/run-vm.sh" "way-consent-$MODE"
