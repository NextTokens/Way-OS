#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" peer-edges)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/peer-payload" "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out redteam
export WL_KERNEL_OUT
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$TMPDIR/include/linux/"
cp "$WL_KERNEL_SRC/include/uapi/linux/sched.h" "$TMPDIR/include/linux/"
cp "$WL_KERNEL_SRC/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -pthread -I "$TMPDIR/include" \
	-o "$TMPDIR/peer-payload/peer_edges" "$WL/tests/way-redteam3/peer_edges.c"
gcc -static -O2 -Wall -Wextra -Werror -pthread -I "$TMPDIR/include" \
	-o "$TMPDIR/peer-payload/peer_identity" "$WL/tests/way-redteam3/peer_identity.c"
cp "$WL/tests/way-redteam3/peer-edges-test.sh" "$TMPDIR/peer-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/peer-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-peer-edges
WL_VM_SECONDS=90 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-peer-edges > "$TMPDIR/peer-edges.log" 2>&1 || {
		cat "$TMPDIR/peer-edges.log"; exit 1;
	}
grep '^WAY-RT3-HELD' "$TMPDIR/peer-edges.log"
! grep -q '^WAY-RT3-FAILED' "$TMPDIR/peer-edges.log"
grep -q '^WAY-RT3-HELD clone3 thread descriptor refused' "$TMPDIR/peer-edges.log"
grep -q '^WAY-RT3-HELD B2 distinct peer id=' "$TMPDIR/peer-edges.log"
grep -q '^WAY-RT3-HELD B2 distinct zombie identity' "$TMPDIR/peer-edges.log"
grep -q '^WAY-RT3-HELD B2 distinct dead leader id=' "$TMPDIR/peer-edges.log"
grep -q '^WAY-RT3-HELD B2 pidfd_open(TID, PIDFD_THREAD)' "$TMPDIR/peer-edges.log"
sh "$WL/tests/way-redteam3/judge.sh" peer-edges "$TMPDIR/peer-edges.log"
