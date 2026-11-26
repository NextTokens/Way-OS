#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" decide)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/decide-payload" "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out engine
export WL_KERNEL_OUT
cp "$WL_KERNEL_SRC/include/uapi/linux/way_decide.h" "$TMPDIR/include/linux/"
cp "$WL_KERNEL_SRC/include/uapi/linux/way_engine.h" "$TMPDIR/include/linux/"
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$WL_KERNEL_SRC/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/decide-payload/bind_decide" "$WL/tests/way-redteam3/bind_decide.c"
gcc -static -O2 -Wall -Wextra -Werror -pthread -I "$TMPDIR/include" \
	-o "$TMPDIR/decide-payload/strict_decide" "$WL/tests/way-redteam3/strict_decide.c"
cp "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko" \
	"$WL_KERNEL_OUT/drivers/way/decide/way_decide.ko" "$TMPDIR/decide-payload/"
python3 "$WL/tests/way-redteam3/mk-queue-model.py" "$TMPDIR/decide-payload/stress.waym"
python3 "$WL/tests/way-redteam3/reference-decide.py" \
  "$TMPDIR/decide-payload/stress.waym" "$TMPDIR/decide-payload/reference.txt"
cp "$WL/tests/way-redteam3/decide-test.sh" "$TMPDIR/decide-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/decide-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-decide
WL_VM_SECONDS=180 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-decide > "$TMPDIR/decide.log" 2>&1 || {
		cat "$TMPDIR/decide.log"; exit 1;
	}
cat "$TMPDIR/decide.log"
# The rule first: judge-decide.sh prints the leg's PASS line, which comes last.
sh "$WL/tests/way-redteam3/judge.sh" decide "$TMPDIR/decide.log"
sh "$WL/tests/way-redteam3/judge-decide.sh" "$TMPDIR/decide.log"
