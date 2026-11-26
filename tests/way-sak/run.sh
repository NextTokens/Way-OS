#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-sak} PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out sak
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-sak/build.sh")
python3 "$WL/tests/way-sak/drive.py" "$payload"
# Runtime expiry needs a fresh consent-plane rate window. Run its guest after
# the outside QMP judge has completed and the first guest has stopped.
runtime_payload=$(mktemp -d "$TMPDIR/runtime-payload-XXXXXX")
# Removed however the boot ends (instance_boot exits the suite on a failed boot).
trap 'rm -rf "$runtime_payload"' EXIT
cp -R "$payload/." "$runtime_payload/"
cp "$WL/tests/way-sak/runtime.sh" "$runtime_payload/test.sh"
# Its guest's own lines (tests/way-sak/runtime.sh), in order, through
# tools/instance/guest-lines.sh: this boot's run folder and hand-over, never the runner's status
# or the run its PASS line names alone. Then the failed units of that run's results.
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-sak INSTANCE_FAILED='WAY-SAK FAILED' GUEST_LINES_OUT=$TMPDIR/runtime-instance.log
instance_boot way-sak-runtime "$runtime_payload" 'WAY-SAK overview-at-start (true|false)
WAY-SAK RUNTIME begin
WAY-SAK RUNTIME shipped limits: card 3min, attention 1min
WAY-SAK RUNTIME card denied and desktop restored
WAY-SAK RUNTIME attention desktop restored
WAY-SAK RUNTIME PASS both kiosk deadlines' \
    WL_INSTANCE_BASE=way-prompt WL_INSTANCE_DISPLAY=1 WL_VM_MEMORY=2048 WL_VM_SECONDS=180
sh "$WL/tests/way-sak/units.sh" "$instance_results"
printf 'way-sak: PASS (%s)\n' "$instance_console"
