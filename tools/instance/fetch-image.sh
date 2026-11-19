#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetch the distribution cloud image the instance is made from.
#
# The image is a dated release build, checked three ways: the signature on the
# published SHA-256 list (when the distribution's keyring is on this machine),
# the image against that list, and the image against the hash pinned in
# tools/instance/image.env. It is kept read-only under local/downloads and is
# never booted itself: every instance disk is a copy-on-write overlay of it.
# Run: sh tools/instance/fetch-image.sh
#   WL_INSTANCE_KEYRING  keyring holding the signing key (default: the copy
#                        the distribution installs under /usr/share/keyrings)
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/tools/instance/image.env"

SITE="https://cloud-images.ubuntu.com/releases/$WL_INSTANCE_RELEASE/release-$WL_INSTANCE_SERIAL"
DOWNLOADS="$WL/local/downloads/instance-$WL_INSTANCE_SERIAL"
KEYRING="${WL_INSTANCE_KEYRING:-/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg}"

fail() { echo "fetch-image: $*" >&2; exit 1; }

mkdir -p "$DOWNLOADS"
cd "$DOWNLOADS"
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

# The root partition's identifier, read from the partition table at the start
# of the image (copied out sparse; the image itself is not opened for writing).
PATH="$PATH:/usr/sbin:/sbin"
SCRATCH="$WL/local/tmp/way-instance"
mkdir -p "$SCRATCH"
qemu-img dd -f qcow2 -O raw bs=1M count=1 if="$WL_INSTANCE_IMAGE" of="$SCRATCH/table.raw"
truncate -s "$(qemu-img info "$WL_INSTANCE_IMAGE" | sed -n 's/^virtual size: .*(\([0-9]*\) bytes)$/\1/p')" "$SCRATCH/table.raw"
partuuid=$(sfdisk -d "$SCRATCH/table.raw" 2>/dev/null |
    sed -n 's/.*uuid=\([0-9A-Fa-f-]*\), *name="cloudimg-rootfs".*/\1/p' | tr 'A-F' 'a-f')
rm -f "$SCRATCH/table.raw"
[ -n "$partuuid" ] || fail "no partition named cloudimg-rootfs in the image"
if [ -n "$WL_INSTANCE_ROOT_PARTUUID" ]; then
    [ "$partuuid" = "$WL_INSTANCE_ROOT_PARTUUID" ] || fail "root partition is $partuuid, image.env says $WL_INSTANCE_ROOT_PARTUUID"
else
    echo "note: image.env has no root partition yet; pin WL_INSTANCE_ROOT_PARTUUID=\"$partuuid\""
fi
echo "verified root partition $partuuid"
