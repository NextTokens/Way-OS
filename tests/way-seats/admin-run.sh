#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=${WL_SEATS_SCRATCH:-$WL/local/tmp/way-seats}
export WL_KERNEL_SRC=$WL/linux
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" image)}
export WL_KERNEL_OUT
payload=$TMPDIR/admin-payload
mkdir -p "$payload"
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static \
    image/firstboot.rs -o "$payload/way-firstboot"
cp tests/way-seats/admin-test.sh "$payload/test.sh"
cp tests/way-seats/boundary-test.sh image/guest/session desktop/prompt/session-control "$payload/"
mv "$payload/session" "$payload/session-supervisor"
printf '#!/bin/sh\nset -eu\ncd /way/payload\nexec sh ./test.sh\n' > "$payload/run.sh"
WL_INSTANCE_BASE=desktop WL_VM_SECONDS=240 sh tools/instance/run-instance.sh "$payload"
