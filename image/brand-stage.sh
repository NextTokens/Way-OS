#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Stage the WayLinux brand into an image builder's payload (brand/README.md): the two packages
# built from brand/ at the payload kernel's source date, the guest step and the configuration.
# The earlier base's builder only (image/build.sh): the Debian base stages its own in the guest
# (image/debian/brand.sh, --base debian).
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
payload=${1:?payload directory}
[ -f "$payload/kernel/source-date-epoch" ] || { echo 'way-brand: payload has no source date' >&2; exit 1; }
work=${TMPDIR:?}/brand-stage
SOURCE_DATE_EPOCH=$(cat "$payload/kernel/source-date-epoch") \
    python3 "$WL/brand/brand.py" --base ubuntu stage "$work" "$(git -C "$WL" rev-parse HEAD)" >/dev/null
rm -rf "${payload:?}/brand"
mkdir -p "$payload/brand"
cp "$work/waylinux-brand.deb" "$work/waylinux-base-files.deb" "$WL/brand/brand.conf" \
    "$WL/image/brand.sh" "$payload/brand/"
rm -rf "${work:?}"
