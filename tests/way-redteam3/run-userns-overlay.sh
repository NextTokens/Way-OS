#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" userns-overlay)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/userns-overlay-payload" "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
cp "$WL/linux/include/uapi/linux/way.h" "$WL/linux/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/userns-overlay-payload/userns_overlay" "$WL/tests/way-redteam3/userns_overlay.c"
cp "$WL/tests/way-redteam3/userns-overlay-test.sh" "$TMPDIR/userns-overlay-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/userns-overlay-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-userns-overlay
WL_VM_SECONDS=90 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-userns-overlay > "$TMPDIR/userns-overlay.log" 2>&1 || {
		cat "$TMPDIR/userns-overlay.log"; exit 1;
	}
grep '^WAY-RT3-HELD userns overlay read by agent refused EPERM\|^WAY-RT3-NOTRUN ordinary user.s overlay read unavailable: Permission denied; direct read Permission denied' \
	"$TMPDIR/userns-overlay.log"
