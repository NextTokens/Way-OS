#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR="$WL/local/tmp/way-store"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" store)}
export WL_KERNEL_OUT
mkdir -p "$TMPDIR"
PAYLOAD=$(sh "$WL/tests/way-store/build.sh")
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" way-store
status=0
WL_VM_SECONDS=240 sh "$WL/tools/run-vm.sh" way-store > "$TMPDIR/guest.log" 2>&1 || status=$?
grep -E 'WAY-STORE|WAY-TEST|run-vm:|BUG:|WARNING:|panic' "$TMPDIR/guest.log" || true
exit "$status"
