#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetch the upstream kernel release this fork is based on and set up linux/.
#
# The source is a pinned release tarball from kernel.org, checked against the
# SHA-256 pinned in kernel/base.env (taken once from kernel.org's signed
# sha256sums.asc when the release was pinned). Nothing else is fetched: not the
# checksum list, which no pin covers; without a pin the script refuses. The
# unpacked tree becomes its own git repository: tag `base-v<version>` marks
# the release exactly as published, and `main` is the only branch.
# Run: sh tools/fetch-kernel.sh
# WL_KERNEL_OFFLINE=1 uses the cached tarball only; WL_KERNEL_TREE
# and WL_KERNEL_DOWNLOADS can select private paths for a fresh-clone check.
set -eu

WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/kernel/base.env"

VERSION="$WL_KERNEL_VERSION"
TARBALL="linux-$VERSION.tar.xz"
SITE="https://cdn.kernel.org/pub/linux/kernel/v${VERSION%%.*}.x"
DOWNLOADS="${WL_KERNEL_DOWNLOADS:-$WL/local/downloads}"
TREE="${WL_KERNEL_TREE:-$WL/linux}"

fail() { echo "fetch-kernel: $*" >&2; exit 1; }

case "$WL_KERNEL_SHA256" in
*[!0-9a-f]*|'') fail "kernel/base.env pins no SHA-256 for $TARBALL; pin WL_KERNEL_SHA256 first (from kernel.org's signed checksum list)" ;;
esac
[ ${#WL_KERNEL_SHA256} -eq 64 ] || fail "kernel/base.env's WL_KERNEL_SHA256 is not a SHA-256"
mkdir -p "$DOWNLOADS"
cd "$DOWNLOADS"
if [ ! -f "$TARBALL" ]; then
    [ "${WL_KERNEL_OFFLINE:-0}" != 1 ] || fail "offline tarball missing in $DOWNLOADS"
    rm -f "$TARBALL.part"
    curl -q -fL --retry 3 -o "$TARBALL.part" "$SITE/$TARBALL"
    # A download takes the tarball's name only once it is the pinned one.
    have=$(sha256sum "$TARBALL.part" | cut -d' ' -f1)
    [ "$have" = "$WL_KERNEL_SHA256" ] ||
        { rm -f "$TARBALL.part"; fail "hash mismatch against kernel/base.env: downloaded $have, pinned $WL_KERNEL_SHA256"; }
    mv "$TARBALL.part" "$TARBALL"
fi
# The pin alone decides; kernel.org's checksum list is neither fetched nor read.
have=$(sha256sum "$TARBALL" | cut -d' ' -f1)
[ "$have" = "$WL_KERNEL_SHA256" ] || fail "hash mismatch against kernel/base.env: have $have, pinned $WL_KERNEL_SHA256"
echo "verified $TARBALL sha256 $have"

if [ -d "$TREE/.git" ]; then
    echo "linux/ already exists; not touching it"
    exit 0
fi
[ -z "$(ls -A "$TREE" 2>/dev/null)" ] || fail "linux/ exists but is not a git repository"

mkdir -p "$TREE"
echo "unpacking (this takes a few minutes)"
tar -xf "$TARBALL" -C "$TREE" --strip-components=1
git -C "$TREE" init -q -b main
git -C "$TREE" add -A
git -C "$TREE" commit -q -m "Import Linux $VERSION

Unmodified contents of $TARBALL from kernel.org.
SHA-256: $have"
git -C "$TREE" tag "base-v$VERSION"
echo "$TREE ready: branch main on top of base-v$VERSION"
