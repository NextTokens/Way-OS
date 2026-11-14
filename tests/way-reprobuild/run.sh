#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=$WL/local/tmp/way-reprobuild
mkdir -p "$TMPDIR"
exec python3 tests/way-reprobuild/check.py "${WL_KERNEL_OUT:-$WL/local/build/kernel-way-reprobuild}" \
    "${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image}/builder" \
    "${WL_REPRO_IMAGE:-${WL_IMAGE_OUT:-$WL/local/build/way-image}/way-test.qcow2}"
