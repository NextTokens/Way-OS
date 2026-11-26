#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build and run the third-pass connector probe in a private BusyBox guest.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" connector)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/payload" "$TMPDIR/include/linux"
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$TMPDIR/include/linux/way.h"
cp "$WL_KERNEL_SRC/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/lsm.h"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/payload/connector" "$WL/tests/way-redteam3/connector.c"
cp "$WL/tests/way-redteam3/test.sh" "$TMPDIR/payload/test.sh"
. "$WL/tools/kernel-out.sh"
kernel_out redteam
export WL_KERNEL_OUT
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3
WL_VM_SECONDS=90 sh "$WL/tools/run-vm.sh" way-redteam3 > "$TMPDIR/connector.log" 2>&1 || {
	cat "$TMPDIR/connector.log"; exit 1;
}
cat "$TMPDIR/connector.log"
grep -q '^WAY-RT3-KNOWN inherited connector saw foreign fork pid=' "$TMPDIR/connector.log"
sh "$WL/tests/way-redteam3/judge.sh" connector "$TMPDIR/connector.log"
