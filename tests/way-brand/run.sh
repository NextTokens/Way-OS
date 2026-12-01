#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host tests of the WayLinux brand: the brand package, the walk detectors on new pictures and
# the build-time brand check on stand-in disks. No image, no guest. With a built image as the
# first argument, the brand check is also run on it (enforced as the image builders do).
#
# Needs more of the repository than brand/, image/ and tests/way-brand/: the stand-in disks come
# from tests/way-release/fixtures.py, brand-check.py reads ext4 with tools/release/ext4.py and the
# partition table with image/reproducible.py, the detectors are tests/way-image/screens.py, which
# imports the text reader of tests/way-sak (phrase_image.py). It must run in a git checkout: the
# one-copy checks of brand_test.py grep the tracked files (they FAIL outside one), and the
# detectors read the pre-brand screenshots from git (skipped, with a line, outside one).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=${WL_BRAND_SCRATCH:-$WL/local/tmp/way-brand-test}
TOOLROOT=${WL_TOOLROOT:-$WL/local/toolroot-debian}
case "$TOOLROOT" in /*) ;; *) TOOLROOT=$WL/$TOOLROOT ;; esac
export PATH="$TOOLROOT/usr/sbin:$TOOLROOT/usr/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
# This harness uses machine Python; only the selected root's own tool wrappers
# need its libraries. Do not expose the root's libcrypto to machine Python.
unset LD_LIBRARY_PATH
mkdir -p "$TMPDIR"
rc=0
python3 "$WL/tests/way-brand/brand_test.py" || rc=1
python3 "$WL/tests/way-brand/detectors_test.py" || rc=1
python3 "$WL/tests/way-brand/check_test.py" || rc=1
python3 "$WL/tests/way-brand/gate_test.py" || rc=1
if [ "$#" -ge 1 ]; then
    python3 "$WL/image/brand-check.py" --base "${WL_INSTANCE_DIST:-debian}" "$1" || rc=1
fi
[ "$rc" = 0 ] && echo 'way-brand: PASS' || echo 'way-brand: FAIL'
exit "$rc"
