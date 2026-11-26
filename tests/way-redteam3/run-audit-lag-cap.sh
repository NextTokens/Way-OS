#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build then take the lane lock for the single instance guest. Passes only on the guest's
# HELD line; a fixture that did not hold exits 4 (lag-verdict.sh).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" audit-lag-cap)
echo "way-redteam3 run dir: $TMPDIR"
export WL_AUDITQUOTE_OUT="$WL/local/build/way-redteam3-auditquote"
mkdir -p "$TMPDIR"
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-auditquote/build.sh")
cp "$WL/tests/way-redteam3/audit-lag-cap-test.sh" "$payload/test.sh"
cp "$WL/tests/way-redteam3/audit-lag-fixture.sh" "$payload/"
{
	status=0
	flock "$WL/local/locks/lane-heavy.lock" \
		sh "$WL/tools/instance/run-instance.sh" "$payload" 2>&1 || status=$?
	echo "$status" > "$TMPDIR/instance.status"
} | sh "$WL/tools/copy-stream.sh" "$TMPDIR/instance.log"
read -r status < "$TMPDIR/instance.status"
# lag-verdict.sh first (a fixture that did not hold exits 4, a regression 1), then the rule,
# which names the case and gives the result line.
# lag-verdict.sh (a fixture that did not hold exits 4, a regression 1) and the rule, which
# names the case and gives the result line; lag-verdict's PASS line is printed only after both.
verdict=0
sh "$WL/tests/way-redteam3/lag-verdict.sh" audit-lag-cap "$TMPDIR/instance.log" "$status" \
	'WAY-RT3-HELD live quoted lag capped at ' > "$TMPDIR/lag-verdict.out" || verdict=$?
rule=0
sh "$WL/tests/way-redteam3/judge.sh" audit-lag-cap "$TMPDIR/instance.log" || rule=$?
if [ "$verdict" -eq 0 ] && [ "$rule" -ne 0 ]; then
	echo "way-redteam3 audit-lag-cap: FAIL (the one rule of the batteries: the WAY-VERDICT lines above)"
	exit 1
fi
cat "$TMPDIR/lag-verdict.out"
exit "$verdict"
