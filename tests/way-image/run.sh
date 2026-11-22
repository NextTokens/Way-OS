#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
# The base of the walked image (image/build.sh): its own scratch and output by default.
case "${WL_INSTANCE_DIST:-debian}" in
ubuntu) scratch=$WL/local/tmp/way-image ;;
debian) scratch=$WL/local/tmp/way-image-debian ;;
*) echo "way-image: WL_INSTANCE_DIST is ubuntu or debian, not $WL_INSTANCE_DIST" >&2; exit 2 ;;
esac
export TMPDIR=${WL_IMAGE_SCRATCH:-$scratch} PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
exec python3 tests/way-image/walk.py "$@"
