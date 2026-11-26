#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export TMPDIR=${WL_SEATS_SCRATCH:-$WL/local/tmp/way-seats}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
# Without an argument: the standard image that image/build.sh makes.
dist=${WL_INSTANCE_DIST:-debian}
[ "$dist" = debian ] || { echo "way-seats: no image for WL_INSTANCE_DIST=$dist" >&2; exit 2; }
exec python3 tests/way-seats/walk.py "${1:-${WL_IMAGE_OUT:-$WL/local/build/way-image-debian}/way-test.qcow2}"
