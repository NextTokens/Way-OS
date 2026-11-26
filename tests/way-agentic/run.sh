#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=${WL_AGENTIC_TEST_SCRATCH:-$WL/local/tmp/way-agentic}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
. "$WL/tools/instance/base.sh"
payload=$(sh "$WL/tests/way-agentic/build.sh")
name=way-agentic-state-$(date +%Y%m%d-%H%M%S)-$$
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-agentic INSTANCE_FAILED='WAY-AGENTIC FAILED' INSTANCE_LOCK=$WL/local/locks/lane-heavy.lock
# Each boot passes on its guest's own lines: those of tools/instance/payloads/way-agentic/test.sh
# (with tests/way-agentic/user-test.sh) on the first, those of reboot-test.sh on the second.
instance_boot state "$payload" 'WAY-AGENTIC PASS questions and hostile input execute nothing
WAY-AGENTIC PASS ai exact action; real card; root requester; one systemd restart
WAY-AGENTIC PASS unprivileged system event (stopped at rights check|refused by receiver)
WAY-AGENTIC PASS real failing unit; authenticated event; root runbook card; rate limit; one effect
WAY-AGENTIC PASS native audit refusal burst starts audited telemetry runbook
WAY-AGENTIC PASS real PSI held above 10\.0 for 65 s; one effect; cooldown; fall and rise re-armed once
WAY-AGENTIC PASS two private triggers, cross-user denial, own card, confinement, durable rates and scoped native/PSI events
WAY-AGENTIC PASS all steps and refusals on kernel chain; TPM VERIFIED' WL_INSTANCE_COMMIT="$name" WL_VM_SECONDS=300
reboot=$TMPDIR/reboot-$$
mkdir -p "$reboot"
cp "$WL/tests/way-agentic/reboot-test.sh" "$reboot/test.sh"
cp "$WL/tools/instance/payloads/way-agentic/run.sh" "$reboot/run.sh"
cp "$WL/tools/instance/payloads/way-agentic/bases" "$reboot/"
instance_boot reboot "$reboot" 'WAY-AGENTIC PASS reboot retained rate limit with new boot linkage
WAY-AGENTIC PASS two user rate states retain cooldown across reboot' WL_INSTANCE_BASE="$name" WL_VM_SECONDS=120
rm "$INSTANCE_OUT/${name:?}.qcow2"
printf 'way-agentic: PASS two boots (private disk %s removed)\n' "$name"
