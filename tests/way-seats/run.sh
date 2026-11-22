#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${WL_SEATS_SCRATCH:-$WL/local/tmp/way-seats}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
# Without an argument: the standard image that image/build.sh makes.
dist=${WL_INSTANCE_DIST:-debian}
suffix=
[ "$dist" = ubuntu ] || suffix=-$dist
exec python3 tests/way-seats/walk.py "${1:-${WL_IMAGE_OUT:-$WL/local/build/way-image$suffix}/way-test.qcow2}"
