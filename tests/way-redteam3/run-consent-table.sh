#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" consent-table)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/consent-table-payload" "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out redteam
export WL_KERNEL_OUT
cp "$WL_KERNEL_SRC/include/uapi/linux/way_consent.h" "$TMPDIR/include/linux/"
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$TMPDIR/include/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$TMPDIR/include" \
	-o "$TMPDIR/consent-table-payload/consent_table" "$WL/tests/way-redteam3/consent_table.c"
cp "$WL/tests/way-redteam3/consent-table-test.sh" "$TMPDIR/consent-table-payload/test.sh"
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/consent-table-payload" \
	sh "$WL/tools/mk-initramfs.sh" way-redteam3-consent-table
WL_VM_SECONDS=90 WL_GUEST_MODULES=none \
	sh "$WL/tools/run-vm.sh" way-redteam3-consent-table > "$TMPDIR/consent-table.log" 2>&1 || {
		cat "$TMPDIR/consent-table.log"; exit 1;
	}
grep -E '^WAY-RT3-(HELD|FAILED)' "$TMPDIR/consent-table.log"
! grep -q '^WAY-RT3-FAILED' "$TMPDIR/consent-table.log"
grep -q '^WAY-RT3-HELD consent expiry released waiting place' "$TMPDIR/consent-table.log"
grep -q '^WAY-RT3-HELD root control issued and withdrew' "$TMPDIR/consent-table.log"
grep -q '^WAY-RT3-HELD closing eight requester descriptors freed' "$TMPDIR/consent-table.log"
grep -q '^WAY-RT3-HELD uid 62014 refused ENOSPC before' "$TMPDIR/consent-table.log"
sh "$WL/tests/way-redteam3/judge.sh" consent-table "$TMPDIR/consent-table.log"
