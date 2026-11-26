#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the payload, then locks each heavy guest boot independently.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" audit-live-race)
echo "way-redteam3 run dir: $TMPDIR"
export WL_AUDITQUOTE_OUT="$WL/local/build/way-redteam3-auditquote"
mkdir -p "$TMPDIR"
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-auditquote/build.sh")
cp "$WL/tests/way-redteam3/audit-live-race-test.sh" "$payload/test.sh"
for mode in rewrite truncate; do
	printf '%s\n' "$mode" > "$payload/mode"
	{ flock "$WL/local/locks/lane-heavy.lock" \
		sh "$WL/tools/instance/run-instance.sh" "$payload" 2>&1 || echo $? > "$TMPDIR/$mode.status"; } |
		sh "$WL/tools/copy-stream.sh" "$TMPDIR/$mode.log"
	[ ! -s "$TMPDIR/$mode.status" ] || exit "$(cat "$TMPDIR/$mode.status")"
done
sh "$WL/tests/way-redteam3/judge.sh" audit-live-race "$TMPDIR/rewrite.log" "$TMPDIR/truncate.log"
