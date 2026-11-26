#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=${WL_W1_SCRATCH:-$WL/local/tmp/way-w1}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-w1 INSTANCE_FAILED='WAY-W1 FAILED'
payload=$(sh "$WL/tests/way-w1/build.sh")
# tools/instance/payloads/way-w1/test.sh: its two PASS lines, the last after the instance gate.
instance_boot way-w1 "$payload" 'WAY-W1 PASS real card, approval, redemption, systemd restart and repeated poll
WAY-W1 PASS full instance gate; TPM VERIFIED'
printf 'way-w1: PASS (%s)\n' "$instance_console"
