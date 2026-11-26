#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# This script takes the heavy lane lock itself; do not wrap it in flock.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" ext4-edges)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/payload"
cp "$WL/tools/release/ext4.py" "$TMPDIR/payload/"
cp "$WL/tests/way-redteam3/ext4_edges.py" "$TMPDIR/payload/"
cp "$WL/tests/way-redteam3/ext4-edges-instance.sh" "$TMPDIR/payload/run.sh"
cp "$WL/tests/way-redteam3/bases" "$TMPDIR/payload/"
{ flock "$WL/local/locks/lane-heavy.lock" \
	sh "$WL/tools/instance/run-instance.sh" "$TMPDIR/payload" 2>&1 || echo $? > "$TMPDIR/instance.status"; } |
	sh "$WL/tools/copy-stream.sh" "$TMPDIR/instance.log"
[ ! -s "$TMPDIR/instance.status" ] || exit "$(cat "$TMPDIR/instance.status")"
sh "$WL/tests/way-redteam3/judge.sh" ext4-edges "$TMPDIR/instance.log"
