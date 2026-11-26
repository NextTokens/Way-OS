#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=${WL_SEATS_SCRATCH:-$WL/local/tmp/way-seats}
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
payload=$TMPDIR/admin-payload
mkdir -p "$payload"
# way-firstboot as its recipe builds it (image/programs.sh, image/programs.policy).
sh image/programs.sh OUT="$WL/local/build/way-seats/image" KERNEL_SRC="$WL_KERNEL_SRC" >/dev/null
cp "$WL/local/build/way-seats/image/bin/way-firstboot" "$payload/way-firstboot"
cp tests/way-seats/admin-test.sh "$payload/test.sh"
cp tests/way-seats/bases "$payload/"
cp tests/way-seats/boundary-test.sh image/guest/session desktop/prompt/session-control "$payload/"
mv "$payload/session" "$payload/session-supervisor"
printf '#!/bin/sh\nset -eu\ncd /way/payload\nexec sh ./test.sh\n' > "$payload/run.sh"
# tests/way-seats/admin-test.sh and boundary-test.sh: their PASS lines, in order
# (tools/instance/guest-lines.sh).
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-seats-admin INSTANCE_FAILED='WAY-SEATS FAILED'
instance_boot way-seats-admin "$payload" 'WAY-SEATS PASS admin add-user, invalid name, rollback
WAY-SEATS PASS nomination switch, SAK hold, kiosk races, timeout restore, greeter takeover, desktop binding, and distinct missing/unavailable/slow phrase states plus helper transitions' \
    WL_INSTANCE_BASE=desktop WL_VM_SECONDS=240
printf 'way-seats-admin: PASS (%s)\n' "$instance_console"
