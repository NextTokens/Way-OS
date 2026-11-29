#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Check that kernel/series/ rebuilds the kernel tree exactly from the upstream release.
#
# The release tarball is fetched and hash-checked by tools/fetch-kernel.sh (against the hash
# pinned in kernel/base.env alone; no checksum list is fetched) and unpacked into a fresh repository; the series
# is applied with `git am`; the resulting tree must be the one kernel/series.tree names. When
# linux/ exists (and is not the tree made here), its main must hold that tree too. Needs no
# root, no KVM and no build: git, curl, tar and xz, about 2 GB of disk and a few minutes.
#
# The commits made here (the release import and the applied series) carry a placeholder
# identity of their own, so the check runs where no git identity is configured.
#
# Usage: sh tools/check-series.sh [--into DIR]
#   --into DIR         make the tree in DIR (absent or empty) and keep it, e.g. linux/ on a
#                      machine that has none yet; without it a scratch tree is made and removed
#   WL_SERIES_SCRATCH  parent of the scratch tree (default local/tmp/check-series)
#   WL_KERNEL_OFFLINE=1 and WL_KERNEL_DOWNLOADS as for tools/fetch-kernel.sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/kernel/base.env"
want=$(cat "$WL/kernel/series.tree")
fail() { echo "check-series: FAIL: $*" >&2; exit 1; }
export GIT_AUTHOR_NAME=check-series GIT_AUTHOR_EMAIL=check-series@example.invalid
export GIT_COMMITTER_NAME=check-series GIT_COMMITTER_EMAIL=check-series@example.invalid
if [ "${1:-}" = --into ]; then
    [ -n "${2:-}" ] || fail "--into needs a directory"
    [ -z "$(ls -A "$2" 2>/dev/null)" ] || fail "$2 exists and is not empty"
    mkdir -p "$2"
    TREE=$(CDPATH= cd -- "$2" && pwd && echo .)
    TREE=${TREE%?}; TREE=${TREE%?}
else
    [ $# -eq 0 ] || fail "usage: sh tools/check-series.sh [--into DIR]"
    PARENT=${WL_SERIES_SCRATCH:-$WL/local/tmp/check-series}
    mkdir -p "$PARENT"
    SCRATCH=$(mktemp -d "$PARENT/series.XXXXXXXX")
    trap 'rm -rf "${SCRATCH:?}"' EXIT
    TREE=$SCRATCH/linux
fi

WL_KERNEL_TREE="$TREE" sh "$WL/tools/fetch-kernel.sh"
set -- "$WL"/kernel/series/*.patch
[ -f "$1" ] || fail "kernel/series/ holds no patch"
git -C "$TREE" -c commit.gpgsign=false am -q --keep-cr "$@" ||
    fail "the series does not apply to base-v$WL_KERNEL_VERSION"
have=$(git -C "$TREE" rev-parse 'HEAD^{tree}')
echo "check-series: $# patches on base-v$WL_KERNEL_VERSION give tree $have"
[ "$have" = "$want" ] || fail "kernel/series.tree names $want"
if [ -d "$WL/linux/.git" ]; then
    linux_tree=$(CDPATH= cd -- "$WL/linux" && pwd && echo .)
    linux_tree=${linux_tree%?}; linux_tree=${linux_tree%?}
    if [ "$linux_tree" != "$TREE" ]; then
        main=$(git -C "$WL/linux" rev-parse 'main^{tree}')
        [ "$main" = "$want" ] || fail "linux/ main holds tree $main: the series is not its export"
        echo "check-series: linux/ main holds the same tree"
    fi
fi
echo "check-series: PASS"
