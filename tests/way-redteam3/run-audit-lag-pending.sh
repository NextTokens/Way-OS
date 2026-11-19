#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build then take the lane lock for the single instance guest. The guest judges its
# final cap sample as HELD or OPEN; a fixture that did not hold (it used to say NOTRUN,
# and the step passed) exits 4 (lag-verdict.sh).
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" audit-lag-pending)
echo "way-redteam3 run dir: $TMPDIR"
export WL_AUDITQUOTE_OUT="$WL/local/build/way-redteam3-auditquote"
mkdir -p "$TMPDIR"
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-auditquote/build.sh")
cp "$WL/tests/way-redteam3/audit-lag-pending-test.sh" "$payload/test.sh"
cp "$WL/tests/way-redteam3/audit-lag-fixture.sh" "$payload/"
{
	status=0
	flock "$WL/local/locks/lane-heavy.lock" \
		sh "$WL/tools/instance/run-instance.sh" "$payload" 2>&1 || status=$?
	echo "$status" > "$TMPDIR/instance.status"
} | tee "$TMPDIR/instance.log"
read -r status < "$TMPDIR/instance.status"
sh "$WL/tests/way-redteam3/lag-verdict.sh" audit-lag-pending "$TMPDIR/instance.log" "$status" \
	'WAY-RT3-HELD RT3-4 ' 'WAY-RT3-OPEN RT3-4 '
