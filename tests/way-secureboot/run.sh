#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
case "${WL_INSTANCE_DIST:-debian}" in
debian) export WL_SECUREBOOT_SCRATCH=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot-debian}
   export WL_SECUREBOOT_OUT=${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot-debian} ;;
*) echo "way-secureboot: WL_INSTANCE_DIST is debian, not $WL_INSTANCE_DIST: the earlier base's Secure Boot path has left the tree" >&2; exit 2 ;;
esac
export TMPDIR=$WL_SECUREBOOT_SCRATCH PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
# The scratch's keys, made when incomplete, stay as they are while this run uses them.
. "$WL/image/secureboot/keys.sh"
secureboot_keys
exec python3 tests/way-secureboot/walk.py "$@"
