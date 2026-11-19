#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Refresh kernel/series/ from the kernel tree's main: the patches of base-v<version>..main as
# git format-patch writes them, with every Date: header the same instant in UTC (the published
# history keeps no local time-zone offset, see docs/HISTORY.md), and kernel/series.tree.
# Then check the result with `sh tools/check-series.sh`, and commit kernel/series/ and
# kernel/series.tree together.
#
# Usage: sh tools/export-series.sh
#   WL_KERNEL_TREE  the kernel repository (default linux/ of this checkout)
#   WL_SERIES_BASE  the base ref (default base-v$WL_KERNEL_VERSION from kernel/base.env)
#   WL_SERIES_OUT   where series/ and series.tree go (default kernel/ of this checkout)
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
. "$WL/kernel/base.env"
TREE=${WL_KERNEL_TREE:-$WL/linux}
BASE=${WL_SERIES_BASE:-base-v$WL_KERNEL_VERSION}
OUT=${WL_SERIES_OUT:-$WL/kernel}
SERIES=$OUT/series
fail() { echo "export-series: FAIL: $*" >&2; exit 1; }
git -C "$TREE" rev-parse --verify --quiet "$BASE^{commit}" > /dev/null || fail "no $BASE in $TREE"
git -C "$TREE" rev-parse --verify --quiet "main^{commit}" > /dev/null || fail "no main in $TREE"
mkdir -p "$WL/local/tmp"
NEW=$(mktemp -d "$WL/local/tmp/export-series.XXXXXXXX")
trap 'rm -rf "${NEW:?}"' EXIT
# TZ=UTC: what git writes itself (none in format-patch output today) is in UTC too.
TZ=UTC git -C "$TREE" format-patch -q -o "$NEW" "$BASE..main"
set -- "$NEW"/*.patch
[ -e "$1" ] || fail "no patch between $BASE and main"
python3 -B "$WL/tools/patch-dates-utc.py" "$@"
python3 -B "$WL/tools/patch-dates-utc.py" --check "$@" > /dev/null || fail "a Date: header is not in UTC"
mkdir -p "$SERIES"
find "${SERIES:?}" -maxdepth 1 -name '*.patch' -type f -delete
cp "$@" "$SERIES/"
git -C "$TREE" rev-parse 'main^{tree}' > "$OUT/series.tree"
echo "export-series: $# patches in $SERIES, tree $(cat "$OUT/series.tree"); now sh tools/check-series.sh"
