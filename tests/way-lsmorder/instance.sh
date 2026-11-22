#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The instance case of tests/way-lsmorder: one run of the Ubuntu instance
# (tools/instance/run-instance.sh, security=apparmor from tools/instance/boot.sh)
# with tests/way-lsmorder/instance-run.sh as its payload. Heavy: run it under the
# heavy lane lock, as `flock local/locks/lane-heavy.lock sh tests/way-lsmorder/instance.sh`.
# Takes the variables of run-instance.sh (WL_KERNEL_SRC, WL_KERNEL_OUT, WL_INSTANCE_BASE).
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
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
sh "$WL/tools/instance/run-instance.sh" "$PAYLOAD"
