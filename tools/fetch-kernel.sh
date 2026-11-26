#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetch the upstream kernel release this fork is based on and set up linux/.
#
# The source is a pinned release tarball from kernel.org, checked against the
# published SHA-256 list and against the hash pinned in kernel/base.env. The
# unpacked tree becomes its own git repository: tag `base-v<version>` marks
# the release exactly as published, and `main` is the only branch.
# Run: sh tools/fetch-kernel.sh
# WL_KERNEL_OFFLINE=1 uses the cached tarball and checksum list; WL_KERNEL_TREE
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

mkdir -p "$DOWNLOADS"
cd "$DOWNLOADS"
if [ ! -f "$TARBALL" ]; then
    [ "${WL_KERNEL_OFFLINE:-0}" != 1 ] || fail "offline tarball missing in $DOWNLOADS"
    curl -q -fL --retry 3 -o "$TARBALL.part" "$SITE/$TARBALL"
    mv "$TARBALL.part" "$TARBALL"
fi
if [ "${WL_KERNEL_OFFLINE:-0}" = 1 ]; then
    [ -f sha256sums.asc ] || fail "offline checksum list missing in $DOWNLOADS"
else
    curl -q -fsSL --retry 3 -o sha256sums.asc "$SITE/sha256sums.asc"
fi

have=$(sha256sum "$TARBALL" | cut -d' ' -f1)
published=$(awk -v name="$TARBALL" '$2 == name { print $1 }' sha256sums.asc)
[ -n "$published" ] || fail "$TARBALL is not listed in kernel.org's sha256sums.asc"
[ "$have" = "$published" ] || fail "hash mismatch: have $have, kernel.org lists $published"
if [ -n "$WL_KERNEL_SHA256" ]; then
    [ "$have" = "$WL_KERNEL_SHA256" ] || fail "hash mismatch against kernel/base.env: have $have"
else
    echo "note: kernel/base.env has no pinned hash yet; pin WL_KERNEL_SHA256=\"$have\""
fi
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
