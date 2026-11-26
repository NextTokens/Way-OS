#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Each instance boot takes lane-heavy.lock after the kernel is ready.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" quote-rotation)
echo "way-redteam3 run dir: $TMPDIR"
export WL_AUDITQUOTE_OUT="$WL/local/build/way-redteam3-auditquote"
mkdir -p "$TMPDIR"
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-auditquote/build.sh")
cp "$WL/tests/way-redteam3/quote-rotation-test.sh" "$payload/test.sh"
WL_INSTANCE_COMMIT=way-redteam3-quote-rotation \
	flock "$WL/local/locks/lane-heavy.lock" sh "$WL/tools/instance/run-instance.sh" "$payload" \
	> "$TMPDIR/first.log" 2>&1 || { cat "$TMPDIR/first.log"; exit 1; }
cat "$TMPDIR/first.log"
grep -q '^WAY-RT3-HELD first real TPM quote pinned$' "$TMPDIR/first.log"
grep -q '^run-instance: kept the disk as ' "$TMPDIR/first.log"
WL_INSTANCE_BASE=way-redteam3-quote-rotation \
	flock "$WL/local/locks/lane-heavy.lock" sh "$WL/tools/instance/run-instance.sh" "$payload" \
	> "$TMPDIR/second.log" 2>&1 || { cat "$TMPDIR/second.log"; exit 1; }
cat "$TMPDIR/second.log"
grep -q '^WAY-RT3-HELD two real TPM quotes require both independent pins$' "$TMPDIR/second.log"
grep -q '^run-instance: PASS' "$TMPDIR/second.log"
echo 'WAY-RT3-HELD quote rotation two-boot guest complete' | sh "$WL/tools/copy-stream.sh" "$TMPDIR/verdict.log"
sh "$WL/tests/way-redteam3/judge.sh" quote-rotation "$TMPDIR/first.log" "$TMPDIR/second.log" "$TMPDIR/verdict.log"
