#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" binfmt)
echo "way-redteam3 run dir: $TMPDIR"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}" WL_KERNEL_OUT="$WL/local/build/kernel-way-redteam3-binfmt"
export WL_KERNEL_FRAGMENTS="$WL/kernel/configs/way-lsm.config $WL/kernel/configs/way-consent.config $WL/kernel/configs/way-store.config $WL/kernel/configs/way-sak.config $WL/tests/way-redteam/kernel.config $WL/tests/way-redteam3/binfmt.config"
export WL_JOBS="${WL_JOBS:-8}"
mkdir -p "$TMPDIR/binfmt-payload" "$TMPDIR/include/linux"
sh "$WL/tools/build-kernel.sh" dev
# The output this suite reads and boots, held to the boot check before any use
# (tools/kernel-guest-verify.sh --boot): a build on this machine only in the development mode.
sh "$WL/tools/kernel-guest-verify.sh" --boot "$WL_KERNEL_OUT" > /dev/null || { echo "run-binfmt: the kernel $WL_KERNEL_OUT is refused by tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2; exit 2; }
grep -q '^CONFIG_BINFMT_MISC=m$' "$WL_KERNEL_OUT/.config"
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$WL_KERNEL_SRC/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/binfmt-payload/binfmt_request" "$WL/tests/way-redteam3/binfmt_request.c"
cp "$WL_KERNEL_OUT/fs/binfmt_misc.ko" "$TMPDIR/binfmt-payload/"
cp "$WL/tests/way-redteam3/binfmt-test.sh" "$TMPDIR/binfmt-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/binfmt-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-binfmt
WL_VM_SECONDS=90 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-binfmt > "$TMPDIR/binfmt.log" 2>&1 || {
		cat "$TMPDIR/binfmt.log"; exit 1;
	}
grep '^WAY-RT3-HELD fs-binfmt_misc module request' "$TMPDIR/binfmt.log"
sh "$WL/tests/way-redteam3/judge.sh" binfmt "$TMPDIR/binfmt.log"
