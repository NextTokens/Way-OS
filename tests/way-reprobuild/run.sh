#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-reprobuild}
python3 -B tests/way-reprobuild/selftest.py
. "$WL/tools/kernel-out.sh"
kernel_out image
kernel=$WL_KERNEL_OUT
stage=${WL_REPRO_STAGE:-${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-reprobuild/image}/builder}
image=${WL_REPRO_IMAGE:-${WL_IMAGE_OUT:-$WL/local/build/way-reprobuild}/way-test.qcow2}
printf 'way-reprobuild: scanning kernel=%s stage=%s image=%s\n' "$kernel" "$stage" "$image"
exec python3 -B tests/way-reprobuild/check.py "$kernel" "$stage" "$image"
