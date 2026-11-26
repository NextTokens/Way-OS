#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Prints the version of Debian's qemu-utils that a builder guest must make a shipped qcow2 with:
# the one in the selected tool root's [host-run] section (its MANIFEST), so that the guest's
# conversion and any reading of the result here are the same qemu-img. A staging step writes it
# into the payload; the guest installs exactly that version from the pinned snapshot and
# refuses another (tools/guest-qemu-img.sh check).
#   sh tools/guest-qemu-utils.sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
manifest=$WL_TOOLROOT_SELECTED/host-run/MANIFEST
[ -f "$manifest" ] && [ ! -L "$manifest" ] || {
    echo "guest-qemu-utils: the tool root has no [host-run] MANIFEST ($manifest)" >&2; exit 1; }
version=$(awk '$1 == "qemu-utils" && $3 == "amd64" { print $2 }' "$manifest")
case "$version" in
'' | *[!0-9A-Za-z.+:~-]* | *"
"*) echo "guest-qemu-utils: no single qemu-utils version in $manifest" >&2; exit 1 ;;
esac
printf '%s\n' "$version"
