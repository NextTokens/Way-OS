#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Break an installed preview on purpose and bring it back by docs/preview-recovery.md.
#   sh tests/way-recovery/run.sh uki    the Secure Boot image (secure mode, its variable store)
#   sh tests/way-recovery/run.sh grub   the standard image (BIOS GRUB)
# A heavy-lane command: run it as  flock local/locks/lane-heavy.lock sh tests/way-recovery/run.sh ...
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
dist=${WL_INSTANCE_DIST:-debian}
[ "$dist" = debian ] || { echo "way-recovery: no image for WL_INSTANCE_DIST=$dist" >&2; exit 2; }
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export PYTHONDONTWRITEBYTECODE=1
case "${1:-}" in
uki)
    export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot-debian}
    mkdir -p "$TMPDIR"
    . "$WL/image/secureboot/keys.sh"
    secureboot_keys
    export WAY_SECUREBOOT_MODE=secure WL_RECOVERY_SCRATCH=$TMPDIR
    medium=${2:-${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot-debian}/way-test.qcow2} ;;
grub)
    export TMPDIR=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-debian}
    mkdir -p "$TMPDIR"
    export WL_RECOVERY_SCRATCH=$TMPDIR
    medium=${2:-${WL_IMAGE_OUT:-$WL/local/build/way-image-debian}/way-test.qcow2} ;;
*) echo 'usage: run.sh uki|grub [IMAGE]' >&2; exit 2 ;;
esac
exec python3 tests/way-recovery/walk.py "$1" "$medium"
