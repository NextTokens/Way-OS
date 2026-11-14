#!/bin/sh
# Fetch the upstream kernel release this fork is based on and set up linux/.
#
# The source is a pinned release tarball from kernel.org, checked against the
# published SHA-256 list and against the hash pinned in kernel/base.env. The
# unpacked tree becomes its own git repository: branch `upstream` holds the
# release exactly as published, branch `way` holds this project's work.
# Run: sh tools/fetch-kernel.sh
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
. "$WL/kernel/base.env"

VERSION="$WL_KERNEL_VERSION"
TARBALL="linux-$VERSION.tar.xz"
SITE="https://cdn.kernel.org/pub/linux/kernel/v${VERSION%%.*}.x"
DOWNLOADS="$WL/local/downloads"
TREE="$WL/linux"

fail() { echo "fetch-kernel: $*" >&2; exit 1; }

mkdir -p "$DOWNLOADS"
cd "$DOWNLOADS"
if [ ! -f "$TARBALL" ]; then
    curl -fL --retry 3 -o "$TARBALL.part" "$SITE/$TARBALL"
    mv "$TARBALL.part" "$TARBALL"
fi
curl -fsSL --retry 3 -o sha256sums.asc "$SITE/sha256sums.asc"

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
git -C "$TREE" init -q -b upstream
git -C "$TREE" add -A
git -C "$TREE" commit -q -m "Import Linux $VERSION

Unmodified contents of $TARBALL from kernel.org.
SHA-256: $have"
git -C "$TREE" tag "base-v$VERSION"
git -C "$TREE" checkout -q -b way
echo "linux/ ready: branch way on top of base-v$VERSION"
