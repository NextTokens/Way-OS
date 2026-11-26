#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR="$WL/local/tmp/way-store"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out store
export WL_KERNEL_OUT
mkdir -p "$TMPDIR"
PAYLOAD=$(sh "$WL/tests/way-store/build.sh")
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" way-store
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-store INSTANCE_FAILED='WAY-STORE FAILED'
# tests/way-store/guest/store.c: its first case and its line after every case.
GUEST_LINES_OUT=$TMPDIR/guest.log
vm_boot way-store way-store 'WAY-STORE PASS sealed trust set rejects root additions and altered signature
WAY-STORE PASS all cases' WL_VM_SECONDS=240
printf 'way-store: PASS (%s)\n' "$vm_console"
