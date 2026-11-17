#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR="$WL/local/tmp/way-redteam3/leg2"
mkdir -p "$TMPDIR/decide-payload" "$TMPDIR/include/linux"
export WL_KERNEL_SRC="$WL/linux" WL_RT_RT_SCRATCH="$TMPDIR/rt"
. "$WL/tools/kernel-out.sh"
kernel_out engine
export WL_KERNEL_OUT
cp "$WL/linux/include/uapi/linux/way_decide.h" "$TMPDIR/include/linux/"
cp "$WL/linux/include/uapi/linux/way_engine.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/decide-payload/bind_decide" "$WL/tests/way-redteam3/bind_decide.c"
RT_PAYLOAD=$(sh "$WL/tests/way-redteam/build-rt.sh")
cp "$RT_PAYLOAD/rt" "$TMPDIR/decide-payload/"
cp "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko" \
	"$WL_KERNEL_OUT/drivers/way/decide/way_decide.ko" "$TMPDIR/decide-payload/"
python3 "$WL/tests/way-redteam3/mk-queue-model.py" "$TMPDIR/decide-payload/stress.waym"
cp "$WL/tests/way-redteam3/decide-test.sh" "$TMPDIR/decide-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/decide-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-decide
WL_VM_SECONDS=180 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-decide > "$TMPDIR/decide.log" 2>&1
cat "$TMPDIR/decide.log"
grep -q '^WAY-RT3-HELD decision model bound id=' "$TMPDIR/decide.log"
grep -q '^WAY-RT ok \[decide/hostile\] extreme state values answered by the model' "$TMPDIR/decide.log"
grep -q '^WAY-RT ok \[decide/queue\] decide flood:' "$TMPDIR/decide.log"
grep -q '^WAY-RT3-HELD decision queue recovered' "$TMPDIR/decide.log"
! grep -q '^WAY-RT-FAILED' "$TMPDIR/decide.log"
