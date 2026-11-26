#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Each boot passes on its guest's own lines, not on the runner's exit status alone
# (tools/instance/guest-lines.sh): the lines tools/instance/payloads/way-auditlog/test.sh prints
# only when that boot's checks passed must be on the console the runner names.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditlog}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export WL_AUDITLOG_OUT=${WL_AUDITLOG_OUT:-$WL/local/build/way-auditlog}
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-auditlog INSTANCE_FAILED='WAY-AUDITLOG FAILED'
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-auditlog/build.sh")
name=way-auditlog-$$
instance_boot first "$payload" 'WAY-AUDITLOG PASS collector holds exactly AUDIT_READ
WAY-AUDITLOG PASS live verifier waits for collector and times out when stopped
WAY-AUDITLOG PASS way-audit-check returns the verifier status \(3 lag, 1 refusal, 1 failed dump\) and shows its reasons
WAY-AUDITLOG PASS ordinary user and agent cannot write or unlink log
WAY-AUDITLOG PASS root alter detected
WAY-AUDITLOG PASS root rehash detected
WAY-AUDITLOG PASS root forge detected
WAY-AUDITLOG PASS root truncate detected
WAY-AUDITLOG PASS way-audit-check returns 2 with the reasons of an incomplete journal
WAY-AUDITLOG PASS wrap, restart, tamper, permissions and torn append; ready for second boot' WL_INSTANCE_COMMIT="$name"
instance_boot second "$payload" 'WAY-AUDITLOG PASS collector holds exactly AUDIT_READ
WAY-AUDITLOG PASS prior records survived power cycle and new boot linked them
WAY-AUDITLOG PASS exact kernel drops=[0-9]+ and explicit overwritten records=[0-9]+
WAY-AUDITLOG PASS instance audit journal gate' WL_INSTANCE_BASE="$name"
printf 'way-auditlog: PASS two boots (private disk %s)\n' "$name"
rm "$INSTANCE_OUT/$name.qcow2"
