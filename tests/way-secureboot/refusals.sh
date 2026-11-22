#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
# The base's own scratch and image, as tests/way-secureboot/run.sh and image/secureboot/boot.sh
# name them (the Debian default: way-secureboot-debian): boot.sh takes only a run folder inside
# that scratch, and refusals.py reads both from these values.
case "${WL_INSTANCE_DIST:-debian}" in
ubuntu) export WL_SECUREBOOT_SCRATCH=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot}
   export WL_SECUREBOOT_OUT=${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot} ;;
*) export WL_SECUREBOOT_SCRATCH=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot-debian}
   export WL_SECUREBOOT_OUT=${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot-debian} ;;
esac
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
# The probe build's own error, and a verdict line, when it fails: never a silent exit.
if ! sh tests/way-secureboot/build-probes.sh > "$TMPDIR/probes-build.log" 2>&1; then
    tail -n 25 "$TMPDIR/probes-build.log" >&2
    echo "way-secureboot refusal judge: FAIL the probe build failed (its log: $TMPDIR/probes-build.log)" >&2
    exit 1
fi
exec python3 tests/way-secureboot/refusals.py
