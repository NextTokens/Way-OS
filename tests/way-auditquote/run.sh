#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Each boot of each walk passes on its guest's own lines, not on the runner's exit status alone
# (tools/instance/guest-lines.sh): the lines tests/way-auditquote/test.sh prints only when that
# boot's part of the walk passed must be on the console the runner names.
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
INSTANCE_SUITE=way-auditquote INSTANCE_FAILED='WAY-AUDITQUOTE FAILED'
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-auditquote/build.sh")
printf 'clean\n' > "$payload/mode"
name=way-auditquote-$$
instance_boot clean-first "$payload" 'WAY-AUDITQUOTE PASS forge refused
WAY-AUDITQUOTE PASS other-key refused
WAY-AUDITQUOTE PASS replay refused
WAY-AUDITQUOTE PASS wrong-nonce refused
WAY-AUDITQUOTE PASS first boot quotes and tamper refusals' WL_INSTANCE_COMMIT="$name"
instance_boot clean-second "$payload" 'WAY-AUDITQUOTE PASS persistent TPM key and two quoted boots
WAY-AUDITQUOTE PASS key change, CreatePrimary refusal, PCR13 mismatch and shutdown records' WL_INSTANCE_BASE="$name"
printf 'way-auditquote: PASS two boots (private disk %s)\n' "$name"
rm "$INSTANCE_OUT/$name.qcow2"
for mode in normal-reset powerloss-reset restart-reset; do
    printf '%s\n' "$mode" > "$payload/mode"
    name=way-auditquote-$mode-$$
    # TPM2_Shutdown(STATE) makes the second boot a TPM Restart: resetCount stays, and the
    # verifier gives that boot's history 2 (test.sh, the start-up sequences).
    case "$mode" in
    restart-reset) first="WAY-AUDITQUOTE PASS $mode first boot ended with TPM2_Shutdown\\(STATE\\)" verdict=2 ;;
    *) first="WAY-AUDITQUOTE PASS $mode first boot without TPM2_Shutdown" verdict=0 ;;
    esac
    instance_boot "$mode-first" "$payload" "$first" WL_INSTANCE_COMMIT="$name"
    instance_boot "$mode-second" "$payload" "WAY-AUDITQUOTE PASS $mode resetCount [0-9]+ -> [0-9]+ verdict=$verdict" \
        WL_INSTANCE_BASE="$name"
    rm "$INSTANCE_OUT/$name.qcow2"
    printf 'way-auditquote: PASS %s two boots (private disk %s removed)\n' "$mode" "$name"
done
printf 'crash\n' > "$payload/mode"
instance_boot crash "$payload" 'WAY-AUDITQUOTE PASS orphan PCRS reload, further checkpoints and shutdown'
printf 'way-auditquote: PASS orphan PCRS crash walk\n'
