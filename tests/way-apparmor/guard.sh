#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The control of the layer guard (tools/instance/payloads/desktop/apparmor-loads.sh): one
# instance run of tests/way-apparmor/guard/run.sh on the base WL_INSTANCE_DIST (ubuntu or
# debian), with the instance kernel and the base's prepared disk. Passes when
# tools/instance/run-instance.sh prints PASS. Heavy lane: run it under
# flock local/locks/lane-heavy.lock; it builds nothing but the static program.
#
# Usage: sh tests/way-apparmor/guard.sh
#   WL_TEST_OUT  payload directory (default local/tmp/way-apparmor/guard-payload)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/env.sh"
HERE=$WL/tests/way-apparmor
PAYLOAD=${WL_TEST_OUT:-$WL/local/tmp/way-apparmor/guard-payload}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
rm -rf "${PAYLOAD:?}"
mkdir -p "$PAYLOAD"
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -o "$PAYLOAD/aa_perms" "$HERE/guest/aa_perms.c"
cp "$HERE/guard/run.sh" "$HERE/guard/bases" "$WL/tools/instance/payloads/desktop/apparmor-loads.sh" "$PAYLOAD/"
sh "$WL/tools/instance/run-instance.sh" "$PAYLOAD"
