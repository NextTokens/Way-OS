#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The build-machine path scan of tests/way-reprobuild, pointed at the release
# image, the kernel it was built from and the payload staged for it.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
. tools/release/common.sh
release_space
WL_IMAGE_SCRATCH=$WL_SECUREBOOT_SCRATCH WL_REPRO_IMAGE=$WL_SECUREBOOT_OUT/way-release.qcow2 \
    exec sh tests/way-reprobuild/run.sh
