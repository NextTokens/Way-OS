#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The instance case of tests/way-lsmorder: one run of the Debian instance
# (tools/instance/run-instance.sh, security=apparmor from tools/instance/boot.sh)
# with tests/way-lsmorder/instance-run.sh as its payload, passing on that payload's own lines:
# each of its checks, in order, and "0 failed, 0 not probed" (tools/instance/guest-lines.sh; a
# base whose auditd runs probes two checks less, and fails here). Heavy: run it under the
# heavy lane lock, as `flock local/locks/lane-heavy.lock sh tests/way-lsmorder/instance.sh`.
# Takes the variables of run-instance.sh (WL_KERNEL_SRC, WL_KERNEL_OUT, WL_INSTANCE_BASE).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE=$WL/tests/way-lsmorder
PAYLOAD=${WL_TEST_OUT:-$WL/local/tmp/way-lsmorder/payload-instance}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
rm -rf "${PAYLOAD:?}"
mkdir -p "$PAYLOAD"
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror \
    -o "$PAYLOAD/audit_probe" "$HERE/guest/audit_probe.c"
cp "$HERE/instance-run.sh" "$PAYLOAD/run.sh"
cp "$HERE/bases" "$PAYLOAD/"
cp "$HERE/lsm-order" "$PAYLOAD/expected-order"
chmod 755 "$PAYLOAD" "$PAYLOAD/run.sh" "$PAYLOAD/audit_probe"
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-lsmorder-instance INSTANCE_FAILED='WAY-LSMORDER FAILED'
instance_boot way-lsmorder-instance "$PAYLOAD" 'WAY-LSMORDER ok lsm_order
WAY-LSMORDER ok attr_current_is_the_profile
WAY-LSMORDER ok user_avc_has_the_profile_as_subject
WAY-LSMORDER ok signal_info_has_the_profile
WAY-LSMORDER ok audit_config_changes_are_allowed
WAY-LSMORDER ok obj_pid_has_the_profile
WAY-LSMORDER ok no_audit_context_errors_in_the_boot
WAY-LSMORDER 0 failed, 0 not probed'
printf 'way-lsmorder-instance: PASS (%s)\n' "$instance_console"
