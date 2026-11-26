#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" fanotify-passed)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/fanotify-payload" "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out redteam
export WL_KERNEL_OUT
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$WL_KERNEL_SRC/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/fanotify-payload/fanotify_passed" "$WL/tests/way-redteam3/fanotify_passed.c"
cp "$WL/tests/way-redteam3/fanotify-passed-test.sh" "$TMPDIR/fanotify-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/fanotify-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-fanotify-passed
WL_VM_SECONDS=90 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-fanotify-passed > "$TMPDIR/fanotify-passed.log" 2>&1 || {
		cat "$TMPDIR/fanotify-passed.log"; exit 1;
	}
grep '^WAY-RT3-HELD passed agent fanotify group' "$TMPDIR/fanotify-passed.log"
sh "$WL/tests/way-redteam3/judge.sh" fanotify-passed "$TMPDIR/fanotify-passed.log"
