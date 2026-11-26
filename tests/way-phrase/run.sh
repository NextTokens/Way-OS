#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_PHRASE_SCRATCH=${WL_PHRASE_SCRATCH:-$WL/local/tmp/way-phrase}
export TMPDIR=$WL_PHRASE_SCRATCH PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"
dist=${WL_INSTANCE_DIST:-debian}
[ "$dist" = debian ] || { echo "way-phrase: no image for WL_INSTANCE_DIST=$dist" >&2; exit 2; }
image=${1:-$WL/local/build/way-image-debian/way-test.qcow2}
[ -f "$image" ] || {
    echo "way-phrase: no installed image at $image: image/build.sh makes it (in the heavy lane), or name one as the first argument" >&2
    exit 2
}
sh tests/way-phrase/protocol-run.sh
sh tests/way-phrase/unavailable-run.sh
python3 tests/way-phrase/change.py "$image"
WL_SEATS_SCRATCH=$WL_PHRASE_SCRATCH sh tests/way-seats/run.sh "$image"
