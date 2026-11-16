#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot} PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
# The scratch's keys, made when incomplete, stay as they are while this run uses them.
. "$WL/image/secureboot/keys.sh"
secureboot_keys
sh tests/way-secureboot/build-probes.sh > "$TMPDIR/probes-build.log" 2>&1
exec python3 tests/way-secureboot/refusals.py
