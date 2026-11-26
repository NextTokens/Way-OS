#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
# The base of the walked image (image/build.sh): debian, its own scratch and output by default.
case "${WL_INSTANCE_DIST:-debian}" in
debian) scratch=$WL/local/tmp/way-image-debian ;;
ubuntu) echo "way-image: WL_INSTANCE_DIST=ubuntu is the retired earlier base; the walk judges the debian image only" >&2; exit 2 ;;
*) echo "way-image: WL_INSTANCE_DIST is debian, not $WL_INSTANCE_DIST" >&2; exit 2 ;;
esac
export TMPDIR=${WL_IMAGE_SCRATCH:-$scratch} PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
exec python3 tests/way-image/walk.py "$@"
