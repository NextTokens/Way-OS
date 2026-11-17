#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR="$WL/local/tmp/way-redteam3/leg2"
mkdir -p "$TMPDIR/peer-payload" "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out redteam
export WL_KERNEL_OUT
cp "$WL/linux/include/uapi/linux/way.h" "$TMPDIR/include/linux/"
cp "$WL/linux/include/uapi/linux/sched.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -pthread -I "$TMPDIR/include" \
	-o "$TMPDIR/peer-payload/peer_edges" "$WL/tests/way-redteam3/peer_edges.c"
cp "$WL/tests/way-redteam3/peer-edges-test.sh" "$TMPDIR/peer-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/peer-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-peer-edges
WL_VM_SECONDS=90 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-peer-edges > "$TMPDIR/peer-edges.log" 2>&1
grep '^WAY-RT3-HELD' "$TMPDIR/peer-edges.log"
! grep -q '^WAY-RT3-FAILED' "$TMPDIR/peer-edges.log"
grep -q '^WAY-RT3-HELD clone3 thread descriptor refused' "$TMPDIR/peer-edges.log"
