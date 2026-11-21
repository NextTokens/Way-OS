#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Audit every signature of the built release image. Needs no private key. The preview profile
# (--preview) takes no vendor anchor: only this project's signatures may ship.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
. tools/release/common.sh
image=${1:-$WL_SECUREBOOT_OUT/way-release.qcow2}
epoch=$(cat "$WL_SECUREBOOT_SCRATCH/builder/kernel/source-date-epoch")
release_space
exec python3 tools/release/audit.py "$image" \
    --keys "$WL_SECUREBOOT_SCRATCH/release" --gate "$WL_SECUREBOOT_SCRATCH/gate" \
    --staging "$WL_SECUREBOOT_SCRATCH"/keys/*.crt \
    --source-date-epoch "$epoch" --report "$WL_SECUREBOOT_SCRATCH/audit-$(basename "$image").tsv" \
    --preview
