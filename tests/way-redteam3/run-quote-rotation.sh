#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Each instance boot takes lane-heavy.lock after the kernel is ready.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR="$WL/local/tmp/way-redteam3/leg2/quote"
export WL_AUDITQUOTE_OUT="$WL/local/build/way-redteam3-auditquote"
mkdir -p "$TMPDIR"
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-auditquote/build.sh")
cp "$WL/tests/way-redteam3/quote-rotation-test.sh" "$payload/test.sh"
WL_INSTANCE_COMMIT=way-redteam3-quote-rotation \
	flock "$WL/local/locks/lane-heavy.lock" sh "$WL/tools/instance/run-instance.sh" "$payload"
WL_INSTANCE_BASE=way-redteam3-quote-rotation \
	flock "$WL/local/locks/lane-heavy.lock" sh "$WL/tools/instance/run-instance.sh" "$payload"
echo 'WAY-RT3-HELD quote rotation two-boot guest complete'
