#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${WL_AGENTIC_TEST_SCRATCH:-$WL/local/tmp/way-agentic}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
. "$WL/tools/instance/base.sh"
payload=$(sh "$WL/tests/way-agentic/build.sh")
name=way-agentic-state-$(date +%Y%m%d-%H%M%S)-$$
WL_INSTANCE_COMMIT=$name WL_VM_SECONDS=300 \
    flock "$WL/local/locks/lane-heavy.lock" sh "$WL/tools/instance/run-instance.sh" "$payload"
reboot=$TMPDIR/reboot-$$
mkdir -p "$reboot"
cp "$WL/tests/way-agentic/reboot-test.sh" "$reboot/test.sh"
cp "$WL/tools/instance/payloads/way-agentic/run.sh" "$reboot/run.sh"
cp "$WL/tools/instance/payloads/way-agentic/bases" "$reboot/"
WL_INSTANCE_BASE=$name WL_VM_SECONDS=120 \
    flock "$WL/local/locks/lane-heavy.lock" sh "$WL/tools/instance/run-instance.sh" "$reboot"
rm "$INSTANCE_OUT/${name:?}.qcow2"
