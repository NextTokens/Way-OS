#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The control of the layer guard (tools/instance/payloads/desktop/apparmor-loads.sh): one
# instance run of tests/way-apparmor/guard/run.sh on the base WL_INSTANCE_DIST (ubuntu or
# debian), with the instance kernel and the base's prepared disk. Passes when its console holds
# the guard test's own lines, each check and "checks failed=0", with no FAILED line
# (tools/instance/guest-lines.sh). Heavy lane: run it under
# flock local/locks/lane-heavy.lock; it builds nothing but the static program.
#
# Usage: sh tests/way-apparmor/guard.sh
#   WL_TEST_OUT  payload directory (default local/tmp/way-apparmor/guard-payload)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE=$WL/tests/way-apparmor
PAYLOAD=${WL_TEST_OUT:-$WL/local/tmp/way-apparmor/guard-payload}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
rm -rf "${PAYLOAD:?}"
mkdir -p "$PAYLOAD"
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -o "$PAYLOAD/aa_perms" "$HERE/guest/aa_perms.c"
cp "$HERE/guard/run.sh" "$HERE/guard/bases" "$WL/tools/instance/payloads/desktop/apparmor-loads.sh" "$PAYLOAD/"
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-apparmor-guard INSTANCE_FAILED='WAY-AAGUARD FAILED'
# tests/way-apparmor/guard/run.sh: every check, in its order, and its summary.
instance_boot way-apparmor-guard "$PAYLOAD" "WAY-AAGUARD ok a good profile loads: .*
WAY-AAGUARD ok the guard passes an accepted load
WAY-AAGUARD ok the guard counted the load
WAY-AAGUARD ok the kernel refuses the broken profile: .*
WAY-AAGUARD ok the guard fails a refused load
WAY-AAGUARD ok the guard names the refused profile
WAY-AAGUARD ok the guard counted the refusal
WAY-AAGUARD ok the loader rejects the broken source: .*
WAY-AAGUARD ok the guard fails on the loader's line
WAY-AAGUARD ok the guard shows the loader's line
WAY-AAGUARD ok the kernel refused nothing, the loader failed once
WAY-AAGUARD ok the guard passes a clean install log
WAY-AAGUARD ok the guard's probe records are in the kernel log
WAY-AAGUARD ok journald's missed-messages record is catalogued here \\(.*\\)
WAY-AAGUARD ok journald's binary writes the missed-messages record: \".*\"
WAY-AAGUARD ok an honest missed-messages query that matches nothing writes nothing to its error stream \\(status [0-9]+\\)
WAY-AAGUARD checks failed=0"
printf 'way-apparmor-guard: PASS (%s)\n' "$instance_console"
