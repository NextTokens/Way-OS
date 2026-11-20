#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The build precedes the lane lock; each instance boot takes it once.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" answer-restarts)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/payload/bin" "$TMPDIR/payload/lib"
make -C "$WL/services" -f broker/Makefile way-ask TEST_MOCK=1 \
	OUT_ROOT="$WL/local/build/way-redteam3-ask" EXTRA_CFLAGS=-Werror
cp "$WL/tools/instance/payloads/way-ask/"* "$TMPDIR/payload/"
cp "$WL/tests/way-redteam3/answer-restart-test.sh" "$TMPDIR/payload/test.sh"
for name in wayllm-broker way-askd ai; do
	binary="$WL/local/build/way-redteam3-ask/plain/bin/$name"
	cp "$binary" "$TMPDIR/payload/bin/"
	ldd "$binary" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }
		$1 ~ /^\/.*ld-linux/ { print $1 }' |
	while IFS= read -r library; do cp -L "$library" "$TMPDIR/payload/lib/"; done
done
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
for mode in route broker; do
	printf '%s\n' "$mode" > "$TMPDIR/payload/mode"
	{ flock "$WL/local/locks/lane-heavy.lock" \
		sh "$WL/tools/instance/run-instance.sh" "$TMPDIR/payload" 2>&1 || echo $? > "$TMPDIR/$mode.status"; } |
		tee "$TMPDIR/$mode.log"
	[ ! -s "$TMPDIR/$mode.status" ] || exit "$(cat "$TMPDIR/$mode.status")"
done
sh "$WL/tests/way-redteam3/judge.sh" answer-restarts "$TMPDIR/route.log" "$TMPDIR/broker.log"
