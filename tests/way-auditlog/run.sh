#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditlog}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" instance)}
export WL_KERNEL_OUT
export WL_AUDITLOG_OUT=${WL_AUDITLOG_OUT:-$WL/local/build/way-auditlog}
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-auditlog/build.sh")
name=way-auditlog-$$
WL_INSTANCE_COMMIT=$name sh "$WL/tools/instance/run-instance.sh" "$payload"
WL_INSTANCE_BASE=$name sh "$WL/tools/instance/run-instance.sh" "$payload"
printf 'way-auditlog: PASS two boots (private disk %s)\n' "$name"
rm "$WL/local/build/instance/$name.qcow2"
