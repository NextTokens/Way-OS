#!/bin/sh
# The private variant builds AF_ALG; judge its module request by the chain.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR="$WL/local/tmp/way-redteam3"
mkdir -p "$TMPDIR/alg-payload" "$TMPDIR/include/linux"
cp "$WL/linux/include/uapi/linux/way.h" "$TMPDIR/include/linux/way.h"
cp "$WL/linux/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/lsm.h"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/alg-payload/afalg" "$WL/tests/way-redteam3/afalg.c"
cp "$WL/tests/way-redteam3/alg-test.sh" "$TMPDIR/alg-payload/test.sh"
export WL_KERNEL_OUT="$WL/local/build/kernel-way-redteam3"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/alg-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-alg
WL_VM_SECONDS=90 sh "$WL/tools/run-vm.sh" way-redteam3-alg \
	> "$TMPDIR/alg.log" 2>&1 || { cat "$TMPDIR/alg.log"; exit 1; }
cat "$TMPDIR/alg.log"
grep -q '^WAY-RT3-HELD AF_ALG module request refused' "$TMPDIR/alg.log"
