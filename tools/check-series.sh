#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Check that kernel/series/ rebuilds the kernel tree exactly from the upstream release.
#
# The release tarball is fetched and hash-checked by tools/fetch-kernel.sh (against kernel.org's
# list and the hash pinned in kernel/base.env) and unpacked into a fresh scratch repository;
# the series is applied with `git am`; the resulting tree must be the one kernel/series.tree
# names. When linux/ exists, its main must hold that tree too. Needs no root, no KVM and no
# build: git, curl, tar and xz, about 2 GB of scratch and a few minutes.
#
# Usage: sh tools/check-series.sh
#   WL_SERIES_SCRATCH  parent of the scratch tree (default local/tmp/check-series); the tree
#                      made under it is removed at the end
#   WL_KERNEL_OFFLINE=1 and WL_KERNEL_DOWNLOADS as for tools/fetch-kernel.sh
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
. "$WL/kernel/base.env"
want=$(cat "$WL/kernel/series.tree")
PARENT=${WL_SERIES_SCRATCH:-$WL/local/tmp/check-series}
mkdir -p "$PARENT"
SCRATCH=$(mktemp -d "$PARENT/series.XXXXXXXX")
trap 'rm -rf "${SCRATCH:?}"' EXIT
fail() { echo "check-series: FAIL: $*" >&2; exit 1; }

WL_KERNEL_TREE="$SCRATCH/linux" sh "$WL/tools/fetch-kernel.sh"
set -- "$WL"/kernel/series/*.patch
[ -f "$1" ] || fail "kernel/series/ holds no patch"
git -C "$SCRATCH/linux" -c user.name=check-series -c user.email=check-series@example.invalid \
    -c commit.gpgsign=false am -q --keep-cr "$@" || fail "the series does not apply to base-v$WL_KERNEL_VERSION"
have=$(git -C "$SCRATCH/linux" rev-parse 'HEAD^{tree}')
echo "check-series: $# patches on base-v$WL_KERNEL_VERSION give tree $have"
[ "$have" = "$want" ] || fail "kernel/series.tree names $want"
if [ -d "$WL/linux/.git" ]; then
    main=$(git -C "$WL/linux" rev-parse 'main^{tree}')
    [ "$main" = "$want" ] || fail "linux/ main holds tree $main: the series is not its export"
    echo "check-series: linux/ main holds the same tree"
fi
echo "check-series: PASS"
