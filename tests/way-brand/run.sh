#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host tests of the WayLinux brand: the brand package, the walk detectors on new pictures and
# the build-time brand check on stand-in disks. No image, no guest. With a built image as the
# first argument, the brand check is also run on it (enforced as the image builders do).
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${WL_BRAND_SCRATCH:-$WL/local/tmp/way-brand-test}
export PATH="$WL/local/toolroot/usr/sbin:$WL/local/toolroot/usr/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"
rc=0
python3 "$WL/tests/way-brand/brand_test.py" || rc=1
python3 "$WL/tests/way-brand/detectors_test.py" || rc=1
python3 "$WL/tests/way-brand/check_test.py" || rc=1
if [ "$#" -ge 1 ]; then
    python3 "$WL/image/brand-check.py" --builder "$1" || rc=1
fi
[ "$rc" = 0 ] && echo 'way-brand: PASS' || echo 'way-brand: FAIL'
exit "$rc"
