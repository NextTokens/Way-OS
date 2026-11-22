#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditquote}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export WL_AUDITQUOTE_OUT=${WL_AUDITQUOTE_OUT:-$WL/local/build/way-auditquote}
. "$WL/tools/instance/base.sh"
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-auditquote/build.sh")
printf 'clean\n' > "$payload/mode"
name=way-auditquote-$$
WL_INSTANCE_COMMIT=$name sh "$WL/tools/instance/run-instance.sh" "$payload"
WL_INSTANCE_BASE=$name sh "$WL/tools/instance/run-instance.sh" "$payload"
printf 'way-auditquote: PASS two boots (private disk %s)\n' "$name"
rm "$INSTANCE_OUT/$name.qcow2"
for mode in normal-reset powerloss-reset restart-reset; do
    printf '%s\n' "$mode" > "$payload/mode"
    name=way-auditquote-$mode-$$
    WL_INSTANCE_COMMIT=$name sh "$WL/tools/instance/run-instance.sh" "$payload"
    WL_INSTANCE_BASE=$name sh "$WL/tools/instance/run-instance.sh" "$payload"
    rm "$INSTANCE_OUT/$name.qcow2"
    printf 'way-auditquote: PASS %s two boots (private disk %s removed)\n' "$mode" "$name"
done
printf 'crash\n' > "$payload/mode"
sh "$WL/tools/instance/run-instance.sh" "$payload"
printf 'way-auditquote: PASS orphan PCRS crash walk\n'
