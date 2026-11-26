#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$WL/local/tmp/way-seats
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
source_payload=$(sh tests/way-agentic/build.sh)
payload=$TMPDIR/system-payload
rm -rf "$payload"
cp -R "$source_payload" "$payload"
cp tests/way-seats/system-test.sh "$payload/test.sh"
# tests/way-seats/system-test.sh: its PASS line (tools/instance/guest-lines.sh).
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-seats-system INSTANCE_FAILED='WAY-SEATS FAILED'
instance_boot way-seats-system "$payload" 'WAY-SEATS PASS B nominated; sandboxed loop; confined system trigger minted as 61112; no B card or restart; TPM chain' \
    WL_INSTANCE_BASE=base WL_VM_SECONDS=180
printf 'way-seats-system: PASS (%s)\n' "$instance_console"
