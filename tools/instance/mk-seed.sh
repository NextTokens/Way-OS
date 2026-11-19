#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the cloud-init seed disk for the instance's first boot.
#
# The seed is a small FAT image labelled CIDATA, which cloud-init reads as its
# "NoCloud" source: no network and no metadata service are involved. It holds
# tools/instance/seed/ as it is, and tools/instance/guest/ under way/, which
# the first boot installs. Built with mkfs.vfat and mtools, so no root and no
# mounting. Run: sh tools/instance/mk-seed.sh
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$WL/tools/instance"
OUT="$WL/local/build/instance"
SEED="$OUT/seed.img"

fail() { echo "mk-seed: $*" >&2; exit 1; }
PATH="$PATH:/usr/sbin:/sbin"
command -v mkfs.vfat >/dev/null 2>&1 || fail "mkfs.vfat is not on this machine"
command -v mcopy >/dev/null 2>&1 || fail "mcopy (mtools) is not on this machine"

mkdir -p "$OUT"
rm -f "$SEED"
truncate -s 4M "$SEED"
mkfs.vfat -n CIDATA "$SEED" >/dev/null

# A new instance id makes cloud-init treat the disk it meets as a first boot.
STAGE="$WL/local/tmp/way-instance/seed"
rm -rf "$STAGE"
mkdir -p "$STAGE"
printf 'instance-id: way-instance-%s\nlocal-hostname: way-instance\n' "$(date +%Y%m%d%H%M%S)" > "$STAGE/meta-data"

MTOOLS_SKIP_CHECK=1
export MTOOLS_SKIP_CHECK
mcopy -i "$SEED" "$STAGE/meta-data" "$HERE/seed/user-data" "$HERE/seed/network-config" ::
mmd -i "$SEED" ::way
mcopy -i "$SEED" "$HERE"/guest/* ::way/
echo "mk-seed: $SEED"
