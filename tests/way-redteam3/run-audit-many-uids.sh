#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR="$WL/local/tmp/way-redteam3/leg2"
mkdir -p "$TMPDIR/audit-many-uids-payload" "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out redteam
export WL_KERNEL_OUT
cp "$WL/linux/include/uapi/linux/way.h" "$WL/linux/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/audit-many-uids-payload/audit_many_uids" "$WL/tests/way-redteam3/audit_many_uids.c"
cp "$WL/tests/way-redteam3/audit-many-uids-test.sh" "$TMPDIR/audit-many-uids-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/audit-many-uids-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-audit-many-uids
WL_VM_SECONDS=120 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-audit-many-uids > "$TMPDIR/audit-many-uids.log" 2>&1
grep '^WAY-RT3-HELD audit 248 other uids' "$TMPDIR/audit-many-uids.log"
