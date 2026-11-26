#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" decide-legacy)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/payload" "$TMPDIR/include/linux"
export WL_RT_RT_SCRATCH="$TMPDIR/rt"
. "$WL/tools/kernel-out.sh"
kernel_out engine
export WL_KERNEL_OUT
cp "$WL_KERNEL_SRC/include/uapi/linux/way_decide.h" "$WL_KERNEL_SRC/include/uapi/linux/way_engine.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
  -o "$TMPDIR/payload/bind_decide" "$WL/tests/way-redteam3/bind_decide.c"
rt_payload=$(sh "$WL/tests/way-redteam/build-rt.sh")
cp "$rt_payload/rt" "$TMPDIR/payload/"
cp "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko" \
  "$WL_KERNEL_OUT/drivers/way/decide/way_decide.ko" "$TMPDIR/payload/"
python3 "$WL/tests/way-redteam3/mk-queue-model.py" "$TMPDIR/payload/stress.waym" 300
cp "$WL/tests/way-redteam3/decide-legacy-test.sh" "$TMPDIR/payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/payload" \
  sh "$WL/tools/mk-initramfs.sh" way-redteam3-decide-legacy
WL_VM_SECONDS=180 WL_GUEST_MODULES=none \
  sh "$WL/tools/run-vm.sh" way-redteam3-decide-legacy > "$TMPDIR/decide-legacy.log" 2>&1 || {
    cat "$TMPDIR/decide-legacy.log"; exit 1;
  }
grep '^WAY-RT-\|^WAY-RT3-HELD decision model bound' "$TMPDIR/decide-legacy.log"
grep '^run-vm: PASS' "$TMPDIR/decide-legacy.log"
grep -q '^WAY-RT done decide failed=0' "$TMPDIR/decide-legacy.log"
grep -q '^WAY-RT ok \[decide/queue\] decide flood:' "$TMPDIR/decide-legacy.log"
! grep -q '^WAY-RT-FAILED\|^WAY-RT-OPEN' "$TMPDIR/decide-legacy.log"
sh "$WL/tests/way-redteam3/judge.sh" decide-legacy "$TMPDIR/decide-legacy.log"
