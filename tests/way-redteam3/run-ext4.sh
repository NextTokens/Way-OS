#!/bin/sh
# Stage the parser and test in an instance guest, under the shared heavy lane.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR="$WL/local/tmp/way-redteam3"
PAYLOAD="$TMPDIR/ext4-payload"
mkdir -p "$PAYLOAD"
cp "$WL/tools/release/ext4.py" "$PAYLOAD/ext4.py"
cp "$WL/tests/way-redteam3/ext4_deadline.py" "$PAYLOAD/ext4_deadline.py"
cp "$WL/tests/way-redteam3/ext4-instance.sh" "$PAYLOAD/run.sh"
df -h .
flock "$WL/local/locks/lane-heavy.lock" \
	sh "$WL/tools/instance/run-instance.sh" "$PAYLOAD" \
	> "$TMPDIR/ext4-instance.log" 2>&1
cat "$TMPDIR/ext4-instance.log"
grep -q '^WAY-RT3-OPEN RT3-1 ext4 reader exceeded an expired deadline' \
	"$TMPDIR/ext4-instance.log"
