#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Regression for red-team finding RT3-1: stage the release audit's ext4 reader and its
# hostile filesystem in an instance guest, under the shared heavy lane (taken here: do
# not wrap this script in the lane lock). Passes only when every case held and none
# was open or failed.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR="${WL_RT3_EXT4_SCRATCH:-$WL/local/tmp/way-redteam3-ext4}"
PAYLOAD="$TMPDIR/ext4-payload"
LOG="$TMPDIR/ext4-instance.log"
mkdir -p "$PAYLOAD"
cp "$WL/tools/release/ext4.py" "$PAYLOAD/ext4.py"
cp "$WL/tests/way-redteam3/ext4_deadline.py" "$PAYLOAD/ext4_deadline.py"
cp "$WL/tests/way-redteam3/ext4-instance.sh" "$PAYLOAD/run.sh"
cp "$WL/tests/way-redteam3/bases" "$PAYLOAD/"
df -h "$WL"
status=0
flock "$WL/local/locks/lane-heavy.lock" \
	sh "$WL/tools/instance/run-instance.sh" "$PAYLOAD" > "$LOG" 2>&1 || status=$?
cat "$LOG"
held=$(grep -c '^WAY-RT3-HELD RT3-1 ' "$LOG" || true)
if [ "$status" -ne 0 ] || [ "$held" -ne 3 ] || grep -q '^WAY-RT3-\(OPEN\|FAILED\)' "$LOG"; then
	echo "way-redteam3 ext4: FAIL (instance exit $status, $held of 3 cases held)" >&2
	exit 1
fi
sh "$WL/tests/way-redteam3/judge.sh" ext4 "$LOG"
echo "way-redteam3 ext4: PASS (RT3-1: 3 of 3 cases held)"
