#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" audit-many-uids)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/include/linux"
. "$WL/tools/kernel-out.sh"
kernel_out redteam
export WL_KERNEL_OUT
cp "$WL_KERNEL_SRC/include/uapi/linux/way.h" "$WL_KERNEL_SRC/include/uapi/linux/lsm.h" "$TMPDIR/include/linux/"
for agents in 1 16; do
	payload="$TMPDIR/audit-many-uids-$agents-payload"
	name="way-redteam3-audit-many-uids-$agents"
	log="$TMPDIR/audit-many-uids-$agents.log"
	mkdir -p "$payload"
	gcc -static -O2 -Wall -Wextra -Werror -DAGENTS="$agents" -I "$TMPDIR/include" \
		-o "$payload/audit_many_uids" "$WL/tests/way-redteam3/audit_many_uids.c"
	cp "$WL/tests/way-redteam3/audit-many-uids-test.sh" "$payload/test.sh"
	WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$payload" \
		sh "$WL/tools/mk-initramfs.sh" "$name"
	WL_VM_SECONDS=120 WL_GUEST_MODULES=none \
		sh "$WL/tools/run-vm.sh" "$name" > "$log" 2>&1 || {
			cat "$log"; exit 1;
		}
	grep "^WAY-RT3-MEASURE B1 agents=$agents window=" "$log"
	grep -q "^WAY-RT3-HELD audit all 3 measured windows <=43/s under 248 other active uids with $agents agents" "$log" || {
		cat "$log"; exit 1;
	}
	if grep -q '^WAY-RT3-OPEN RT3-2 audit' "$log"; then
		cat "$log"; exit 1
	fi
	grep '^WAY-RT3-HELD audit all' "$log"
done
totals() {
	awk '/^WAY-RT3-MEASURE B1 / {
		for (i = 1; i <= NF; i++) {
			split($i, item, "=");
			if (item[1] == "target_total") total += item[2];
			if (item[1] == "pool_gap") pool += item[2];
		}
		windows++;
	} END { if (windows != 3) exit 1; print total, pool; }' "$1"
}
set -- $(totals "$TMPDIR/audit-many-uids-1.log")
one_total=$1 one_pool=$2
set -- $(totals "$TMPDIR/audit-many-uids-16.log")
many_total=$1 many_pool=$2
if [ "$many_total" -gt "$one_total" ] && [ "$many_pool" -gt "$one_pool" ]; then
	echo "WAY-RT3-OPEN RT3-2 more agents added $((many_total-one_total)) target records across 24s, including $((many_pool-one_pool)) pool GAPs; 43/s bound held"
else
	echo "WAY-RT3-HELD B1 no measured gain from more agents: one=$one_total sixteen=$many_total pool=$one_pool/$many_pool"
fi | sh "$WL/tools/copy-stream.sh" "$TMPDIR/verdict.log"
sh "$WL/tests/way-redteam3/judge.sh" many-uids "$TMPDIR/audit-many-uids-1.log" "$TMPDIR/audit-many-uids-16.log" "$TMPDIR/verdict.log"
