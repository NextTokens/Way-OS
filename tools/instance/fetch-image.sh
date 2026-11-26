#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetch the distribution cloud image the instance is made from.
#
# Debian publishes a SHA-512 list and no
# signature: the image is checked against that list and against both hashes
# pinned in tools/instance/debian/image.env (debian_fetch below). It is kept
# read-only under local/downloads and is never booted itself: every instance
# disk is a copy-on-write overlay of it.
# Run: sh tools/instance/fetch-image.sh
#   WL_INSTANCE_DIST     the base (tools/instance/base.sh)
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/instance/base.sh"

DOWNLOADS=$(dirname -- "$INSTANCE_IMAGE" && echo .)
DOWNLOADS=${DOWNLOADS%?}; DOWNLOADS=${DOWNLOADS%?}
fail() { echo "fetch-image: $*" >&2; exit 1; }
mkdir -p "$DOWNLOADS"
cd "$DOWNLOADS"

# A download is fetched as <image>.part and becomes <image> only once every check passed
# (promote); one that fails a check is removed, so nothing unverified is ever left where
# prepare.sh looks for the image. An image already in place is checked again in the same way
# (and left where it is when it fails: prepare.sh refuses it too).
download() {
    if [ -f "$WL_INSTANCE_IMAGE" ]; then
        candidate=$WL_INSTANCE_IMAGE
    else
        curl -q -fL --retry 3 -C - -o "$WL_INSTANCE_IMAGE.part" "$1"
        candidate=$WL_INSTANCE_IMAGE.part
    fi
}
refuse() {
    [ "$candidate" = "$WL_INSTANCE_IMAGE" ] || rm -f "$candidate"
    fail "$*"
}
promote() {
    [ "$candidate" = "$WL_INSTANCE_IMAGE" ] || mv "$candidate" "$WL_INSTANCE_IMAGE"
    chmod a-w "$WL_INSTANCE_IMAGE"
}

# Debian's cloud images: a SHA512SUMS list in the build's folder ("<hash>  <name>"), no
# signature on it. The image must match the list and both pinned hashes.
debian_fetch() {
    curl -q -fsSL --retry 3 -o SHA512SUMS "$WL_INSTANCE_SITE/SHA512SUMS"
    published=$(awk -v name="$WL_INSTANCE_IMAGE" '$2 == name { print $1 }' SHA512SUMS)
    [ -n "$published" ] || fail "$WL_INSTANCE_IMAGE is not listed in $WL_INSTANCE_SITE/SHA512SUMS"
    echo "note: Debian publishes no signature for its cloud images; the pin rests on the site's TLS alone" >&2
    download "$WL_INSTANCE_SITE/$WL_INSTANCE_IMAGE"
    have512=$(sha512sum "$candidate" | cut -d' ' -f1)
    [ "$have512" = "$published" ] || refuse "hash mismatch: have sha512 $have512, the site lists $published"
    if [ -n "$WL_INSTANCE_SHA512" ] || [ -n "$WL_INSTANCE_SHA256" ]; then
        [ -n "$WL_INSTANCE_SHA512" ] && [ -n "$WL_INSTANCE_SHA256" ] ||
            refuse "$INSTANCE_ENV pins one of the two hashes and not the other"
        instance_image_verified "$candidate" || refuse "hash mismatch against $INSTANCE_ENV"
    else
        # A new image: the list is all it matched (prepare.sh refuses it until it is pinned).
        echo "note: $INSTANCE_ENV pins no hash yet; pin WL_INSTANCE_SHA512=\"$have512\" WL_INSTANCE_SHA256=\"$(sha256sum "$candidate" | cut -d' ' -f1)\""
    fi
    promote
    echo "verified $WL_INSTANCE_IMAGE sha512 $have512"
    root_partition "type=$WL_INSTANCE_ROOT_TYPE"
}

# The root partition's identifier, read from the partition table at the start
# of the image (copied out sparse; the image itself is not opened for writing).
# $1 is the field of sfdisk's dump that marks it: its name, or its type.
root_partition() {
    PATH="$PATH:/usr/sbin:/sbin"
    SCRATCH="$INSTANCE_SCRATCH"
    mkdir -p "$SCRATCH"
    qemu-img dd -f qcow2 -O raw bs=1M count=1 if="$WL_INSTANCE_IMAGE" of="$SCRATCH/table.raw"
    truncate -s "$(qemu-img info "$WL_INSTANCE_IMAGE" | sed -n 's/^virtual size: .*(\([0-9]*\) bytes)$/\1/p')" "$SCRATCH/table.raw"
    partuuid=$(sfdisk -d "$SCRATCH/table.raw" 2>/dev/null | grep -F -- "$1" |
        sed -n 's/.*uuid=\([0-9A-Fa-f-]*\).*/\1/p' | tr 'A-F' 'a-f')
    rm -f "$SCRATCH/table.raw"
    [ -n "$partuuid" ] && [ "$(printf '%s\n' "$partuuid" | wc -l)" -eq 1 ] || fail "not one root partition ($1) in the image"
    if [ -n "$WL_INSTANCE_ROOT_PARTUUID" ]; then
        [ "$partuuid" = "$WL_INSTANCE_ROOT_PARTUUID" ] || fail "root partition is $partuuid, $INSTANCE_ENV says $WL_INSTANCE_ROOT_PARTUUID"
    else
        echo "note: $INSTANCE_ENV has no root partition yet; pin WL_INSTANCE_ROOT_PARTUUID=\"$partuuid\""
    fi
    echo "verified root partition $partuuid"
}

debian_fetch
