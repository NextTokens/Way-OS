#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Three boots of one private disk: Way, permissive replay, Way. Each passes on its guest's own
# lines (tests/way-auditquote/test.sh, replay-forge.sh, replay.py; tools/instance/guest-lines.sh).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
# The scratch is a folder named way-auditquote under any TMPDIR: the runner takes an instance
# boot's suite word from the name of the folder its payload is built in (tools/instance/run-instance.sh;
# build.sh builds it in $TMPDIR/payload), and the records this suite provokes on purpose are
# excused under suite:way-auditquote alone (tools/kernel-log.allow).
TMPDIR=${TMPDIR:-$WL/local/tmp}
export TMPDIR="${TMPDIR%/}/way-auditquote"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export WL_AUDITQUOTE_OUT=${WL_AUDITQUOTE_OUT:-$WL/local/build/way-auditquote}
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-auditquote-replay INSTANCE_FAILED='WAY-AUDITQUOTE FAILED'
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-auditquote/build.sh")
source_disk=way-auditquote-replay-source-$$
forged_disk=way-auditquote-replay-forged-$$
trap 'rm -f "$INSTANCE_OUT/$source_disk.qcow2" "$INSTANCE_OUT/$forged_disk.qcow2"' EXIT
printf 'replay-source\n' > "$payload/mode"
instance_boot way-auditquote-replay-source "$payload" 'WAY-AUDITQUOTE PASS source boot quoted before replay' \
    WL_INSTANCE_COMMIT="$source_disk"
printf 'replay-forge\n' > "$payload/mode"
instance_boot way-auditquote-replay-forge "$payload" 'WAY-AUDITQUOTE replayed forged event and signed [0-9]+ new TPM quotes
WAY-AUDITQUOTE GAP permissive boot replay received quoted verdict' \
    WL_INSTANCE_BASE="$source_disk" WL_INSTANCE_COMMIT="$forged_disk" \
    WL_VM_APPEND='lsm=capability,landlock,yama,ipe,apparmor,bpf,ima'
printf 'replay-verify\n' > "$payload/mode"
instance_boot way-auditquote-replay-verify "$payload" 'WAY-AUDITQUOTE GAP returned Way boot accepted rewritten quoted history' \
    WL_INSTANCE_BASE="$forged_disk"
echo 'WAY-AUDITQUOTE GAP permissive cross-boot replay remains accepted as quoted'
printf 'way-auditquote-replay: PASS three boots (%s)\n' "$instance_console"
