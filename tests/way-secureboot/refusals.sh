#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot} PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
# The kernel its probes use, then the scratch's keys (made when incomplete): that order
# everywhere. Both stay as they are while this run uses them.
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out secureboot
. "$WL/image/secureboot/keys.sh"
secureboot_keys
sh tests/way-secureboot/build-probes.sh > "$TMPDIR/probes-build.log" 2>&1
exec python3 tests/way-secureboot/refusals.py
