#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name
# The Secure Boot image is the Debian base's (WL_INSTANCE_DIST unset or debian): it builds on the
# fresh-root builder, its boot chain made and signed in the guest (image/secureboot/build-debian.sh,
# unit B7.2). The earlier base's Secure Boot path has left the tree; any other base is refused
# before anything is done.
case "${WL_INSTANCE_DIST:-debian}" in
debian) exec sh "$WL/image/secureboot/build-debian.sh" "$@" ;;
*) echo "image/secureboot/build.sh: WL_INSTANCE_DIST is debian, not $WL_INSTANCE_DIST: the earlier base's Secure Boot image has left the tree" >&2
   exit 2 ;;
esac
