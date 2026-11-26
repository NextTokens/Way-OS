#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" userns-overlay)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/userns-overlay-payload" "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$WL_KERNEL_SRC/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/userns-overlay-payload/userns_overlay" "$WL/tests/way-redteam3/userns_overlay.c"
cp "$WL/tests/way-redteam3/userns-overlay-test.sh" "$TMPDIR/userns-overlay-payload/test.sh"
# The rt battery's user-namespace case (lsm/agent-userns) runs here too: the redteam
# variants build no user namespaces, the instance variant does (tests/way-redteam/README.md).
rt_payload=$(WL_RT_RT_SCRATCH="$TMPDIR/rt" sh "$WL/tests/way-redteam/build-rt.sh")
cp "$rt_payload/rt" "$TMPDIR/userns-overlay-payload/"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/userns-overlay-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-userns-overlay
WL_VM_SECONDS=90 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-userns-overlay > "$TMPDIR/userns-overlay.log" 2>&1 || {
		cat "$TMPDIR/userns-overlay.log"; exit 1;
	}
# The positive control (the user reads the tracefs README through its own overlay) holds
# since root mounts tracefs open to others for the probe (userns_overlay.c); a NOTRUN line,
# which every run on this machine printed before, fails the leg (judge.sh).
grep '^WAY-RT3-\|^WAY-RT-\|^WAY-RT ok \[lsm' "$TMPDIR/userns-overlay.log" || true
sh "$WL/tests/way-redteam3/judge.sh" userns-overlay "$TMPDIR/userns-overlay.log"
