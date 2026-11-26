#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Use the unit's own initramfs. No guest program is executed on the host.
# Usage: sh tests/way-consent/run.sh [normal|audit|off]
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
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
. "$WL/tools/kernel-out.sh"
kernel_out "$VARIANT"
export WL_KERNEL_OUT
PAYLOAD=$(sh "$WL/tests/way-consent/build.sh" "$MODE")
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none \
    sh "$WL/tools/mk-initramfs.sh" "way-consent-$MODE"
# The guest's own lines (tests/way-consent/test.sh, guest/consent.c): with the device, the real
# chain's check and the summary of its tests with none failed; with the module off, its absence.
case "$MODE" in
off) want='WAY-CONSENT ok absent_when_lsm_disabled' ;;
audit) want='WAY-CONSENT ok real_chain_throttling_blocks_transition
WAY-CONSENT ok real_chain_hashes \([0-9]+ records\)
WAY-CONSENT [1-9][0-9]* tests, 0 failed' ;;
*) want='WAY-CONSENT ok real_chain_hashes \([0-9]+ records\)
WAY-CONSENT [1-9][0-9]* tests, 0 failed' ;;
esac
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-consent INSTANCE_FAILED='WAY-CONSENT FAILED'
vm_boot "way-consent-$MODE" "way-consent-$MODE" "$want"
printf 'way-consent: PASS %s (%s)\n' "$MODE" "$vm_console"
