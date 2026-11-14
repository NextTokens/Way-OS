#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-auditquote
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/.worktrees/way-auditquote}
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-way-auditquote}
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-auditquote/build.sh")
name=way-auditquote-reboot-$$
WL_INSTANCE_COMMIT=$name sh "$WL/tools/instance/run-instance.sh" "$payload"
WL_INSTANCE_BASE=$name sh "$WL/tools/instance/run-instance.sh" "$payload"
printf 'way-auditquote: PASS two boots (private disk %s)\n' "$name"
