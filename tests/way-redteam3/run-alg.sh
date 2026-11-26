#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The private variant builds AF_ALG; judge its module request by the chain.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" alg)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/alg-payload" "$TMPDIR/include/linux"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$TMPDIR/include/linux/way.h"
cp "$WL_KERNEL_SRC/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/lsm.h"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/alg-payload/afalg" "$WL/tests/way-redteam3/afalg.c"
cp "$WL/tests/way-redteam3/alg-test.sh" "$TMPDIR/alg-payload/test.sh"
export WL_KERNEL_OUT="$WL/local/build/kernel-way-redteam3"
export WL_KERNEL_FRAGMENTS="$WL/kernel/configs/way-lsm.config $WL/kernel/configs/way-consent.config $WL/kernel/configs/way-store.config $WL/kernel/configs/way-sak.config $WL/tests/way-redteam/kernel.config $WL/tests/way-redteam3/kernel.config"
export WL_JOBS="${WL_JOBS:-8}"
sh "$WL/tools/build-kernel.sh" dev
# The output this suite reads and boots, held to the boot check before any use
# (tools/kernel-guest-verify.sh --boot): a build on this machine only in the development mode.
sh "$WL/tools/kernel-guest-verify.sh" --boot "$WL_KERNEL_OUT" > /dev/null || { echo "run-alg: the kernel $WL_KERNEL_OUT is refused by tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2; exit 2; }
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/alg-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-alg
WL_VM_SECONDS=90 sh "$WL/tools/run-vm.sh" way-redteam3-alg \
	> "$TMPDIR/alg.log" 2>&1 || { cat "$TMPDIR/alg.log"; exit 1; }
cat "$TMPDIR/alg.log"
grep -q '^WAY-RT3-HELD AF_ALG module request refused' "$TMPDIR/alg.log"
sh "$WL/tests/way-redteam3/judge.sh" alg "$TMPDIR/alg.log"
