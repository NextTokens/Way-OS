#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Three boots of one private disk: Way, permissive replay, Way.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditquote}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" instance)}
export WL_KERNEL_OUT
export WL_AUDITQUOTE_OUT=${WL_AUDITQUOTE_OUT:-$WL/local/build/way-auditquote}
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-auditquote/build.sh")
source_disk=way-auditquote-replay-source-$$
forged_disk=way-auditquote-replay-forged-$$
trap 'rm -f "$WL/local/build/instance/$source_disk.qcow2" "$WL/local/build/instance/$forged_disk.qcow2"' EXIT
printf 'replay-source\n' > "$payload/mode"
WL_INSTANCE_COMMIT=$source_disk sh "$WL/tools/instance/run-instance.sh" "$payload"
printf 'replay-forge\n' > "$payload/mode"
WL_INSTANCE_BASE=$source_disk WL_INSTANCE_COMMIT=$forged_disk \
    WL_VM_APPEND='lsm=capability,landlock,yama,ipe,bpf,apparmor,ima' \
    sh "$WL/tools/instance/run-instance.sh" "$payload"
printf 'replay-verify\n' > "$payload/mode"
WL_INSTANCE_BASE=$forged_disk sh "$WL/tools/instance/run-instance.sh" "$payload"
echo 'WAY-AUDITQUOTE GAP permissive cross-boot replay remains accepted as quoted'
