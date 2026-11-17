#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the payload, then locks each heavy guest boot independently.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR="$WL/local/tmp/way-redteam3/leg2/live-race"
export WL_AUDITQUOTE_OUT="$WL/local/build/way-redteam3-auditquote"
mkdir -p "$TMPDIR"
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-auditquote/build.sh")
cp "$WL/tests/way-redteam3/audit-live-race-test.sh" "$payload/test.sh"
for mode in rewrite truncate; do
	printf '%s\n' "$mode" > "$payload/mode"
	flock "$WL/local/locks/lane-heavy.lock" \
		sh "$WL/tools/instance/run-instance.sh" "$payload"
done
