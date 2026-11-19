#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetch the distribution cloud image the instance is made from.
#
# For the Ubuntu base (the default) the image is a dated release build,
# checked three ways: the signature on the published SHA-256 list (when the
# distribution's keyring is on this machine), the image against that list, and
# the image against the hash pinned in tools/instance/image.env. For the Debian
# base (WL_INSTANCE_DIST=debian) Debian publishes a SHA-512 list and no
# signature: the image is checked against that list and against both hashes
# pinned in tools/instance/debian/image.env (debian_fetch below). It is kept
# read-only under local/downloads and is never booted itself: every instance
# disk is a copy-on-write overlay of it.
# Run: sh tools/instance/fetch-image.sh
#   WL_INSTANCE_DIST     the base (tools/instance/base.sh)
#   WL_INSTANCE_KEYRING  keyring holding the signing key (default: the copy
#                        the distribution installs under /usr/share/keyrings)
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/tools/instance/base.sh"

DOWNLOADS=$(dirname "$INSTANCE_IMAGE")
fail() { echo "fetch-image: $*" >&2; exit 1; }
mkdir -p "$DOWNLOADS"
cd "$DOWNLOADS"

# Debian's cloud images: a SHA512SUMS list in the build's folder ("<hash>  <name>"), no
# signature on it. The image must match the list and both pinned hashes.
debian_fetch() {
    curl -fsSL --retry 3 -o SHA512SUMS "$WL_INSTANCE_SITE/SHA512SUMS"
    published=$(awk -v name="$WL_INSTANCE_IMAGE" '$2 == name { print $1 }' SHA512SUMS)
    [ -n "$published" ] || fail "$WL_INSTANCE_IMAGE is not listed in $WL_INSTANCE_SITE/SHA512SUMS"
    echo "note: Debian publishes no signature for its cloud images; the pin rests on the site's TLS alone" >&2
    if [ ! -f "$WL_INSTANCE_IMAGE" ]; then
        curl -fL --retry 3 -C - -o "$WL_INSTANCE_IMAGE.part" "$WL_INSTANCE_SITE/$WL_INSTANCE_IMAGE"
        mv "$WL_INSTANCE_IMAGE.part" "$WL_INSTANCE_IMAGE"
    fi
    have512=$(sha512sum "$WL_INSTANCE_IMAGE" | cut -d' ' -f1)
    have=$(sha256sum "$WL_INSTANCE_IMAGE" | cut -d' ' -f1)
    [ "$have512" = "$published" ] || fail "hash mismatch: have sha512 $have512, the site lists $published"
    [ "$have512" = "$WL_INSTANCE_SHA512" ] || fail "hash mismatch against $INSTANCE_ENV: have sha512 $have512"
    [ "$have" = "$WL_INSTANCE_SHA256" ] || fail "hash mismatch against $INSTANCE_ENV: have sha256 $have"
    chmod a-w "$WL_INSTANCE_IMAGE"
    echo "verified $WL_INSTANCE_IMAGE sha512 $have512 sha256 $have"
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

if [ "$INSTANCE_DIST" = debian ]; then
    debian_fetch
    exit 0
fi

SITE="https://cloud-images.ubuntu.com/releases/$WL_INSTANCE_RELEASE/release-$WL_INSTANCE_SERIAL"
KEYRING="${WL_INSTANCE_KEYRING:-/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg}"
curl -fsSL --retry 3 -o SHA256SUMS "$SITE/SHA256SUMS"
curl -fsSL --retry 3 -o SHA256SUMS.gpg "$SITE/SHA256SUMS.gpg"

# The signature covers the list; the list covers the image.
if [ -f "$KEYRING" ] && command -v gpgv >/dev/null 2>&1; then
    mkdir -p -m 700 gnupg
    signer=$(gpgv --homedir "$DOWNLOADS/gnupg" --keyring "$KEYRING" --status-fd 1 \
        SHA256SUMS.gpg SHA256SUMS 2>/dev/null | awk '$2 == "VALIDSIG" { print $3 }')
    [ -n "$signer" ] || fail "the signature on SHA256SUMS does not verify against $KEYRING"
    [ "$signer" = "$WL_INSTANCE_SIGNER" ] || fail "SHA256SUMS is signed by $signer, not the pinned key"
    echo "verified SHA256SUMS signature by $signer"
else
    echo "note: no keyring at $KEYRING; the signature on SHA256SUMS was not checked" >&2
fi

published=$(awk -v name="*$WL_INSTANCE_IMAGE" '$2 == name { print $1 }' SHA256SUMS)
[ -n "$published" ] || fail "$WL_INSTANCE_IMAGE is not listed in $SITE/SHA256SUMS"

if [ ! -f "$WL_INSTANCE_IMAGE" ]; then
    curl -fL --retry 3 -C - -o "$WL_INSTANCE_IMAGE.part" "$SITE/$WL_INSTANCE_IMAGE"
    mv "$WL_INSTANCE_IMAGE.part" "$WL_INSTANCE_IMAGE"
fi

have=$(sha256sum "$WL_INSTANCE_IMAGE" | cut -d' ' -f1)
[ "$have" = "$published" ] || fail "hash mismatch: have $have, the site lists $published"
if [ -n "$WL_INSTANCE_SHA256" ]; then
    [ "$have" = "$WL_INSTANCE_SHA256" ] || fail "hash mismatch against tools/instance/image.env: have $have"
else
    echo "note: image.env has no pinned hash yet; pin WL_INSTANCE_SHA256=\"$have\""
fi
chmod a-w "$WL_INSTANCE_IMAGE"
echo "verified $WL_INSTANCE_IMAGE sha256 $have"

root_partition 'name="cloudimg-rootfs"'
