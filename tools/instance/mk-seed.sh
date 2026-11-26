#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the cloud-init seed disk for the instance's first boot.
#
# The seed is a small FAT image labelled CIDATA, which cloud-init reads as its
# "NoCloud" source: no network and no metadata service are involved. It holds
# the base's seed folder as it is (tools/instance/seed/ for the default base),
# and the guest folder (tools/instance/guest/, one for both bases; see
# tools/instance/base.sh) under way/, which the first boot installs. Built
# with mkfs.vfat and mtools, so no root and no
# mounting. Run: sh tools/instance/mk-seed.sh (WL_INSTANCE_DIST: the base)
# mkfs.vfat (dosfstools), mcopy and mmd (mtools) are the selected tool root's
# (tools/toolroot-select.sh), by path, never the machine's: a clean Debian machine has neither
# package (the tool root carries both). A tool root without one stops the seed before anything is
# written, with the fetcher's line.
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
HERE="$WL/tools/instance"
. "$HERE/base.sh"
OUT="$INSTANCE_OUT"
SEED="$OUT/seed.img"

fail() { echo "mk-seed: $*" >&2; exit 1; }
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
# Each resolving physically inside the root (toolroot_program).
MKFS_VFAT=$(toolroot_program usr/sbin/mkfs.vfat "mkfs.vfat (dosfstools)" && echo .) || exit 1
MKFS_VFAT=${MKFS_VFAT%?}; MKFS_VFAT=${MKFS_VFAT%?}
MCOPY=$(toolroot_program usr/bin/mcopy "mcopy (mtools)" && echo .) || exit 1
MCOPY=${MCOPY%?}; MCOPY=${MCOPY%?}
MMD=$(toolroot_program usr/bin/mmd "mmd (mtools)" && echo .) || exit 1
MMD=${MMD%?}; MMD=${MMD%?}
# The root's programs with the root's character set modules (codepage 850; toolroot_host_env),
# in a subshell: the machine's programs of this script are not given them.
root_run() { ( toolroot_host_env; exec "$@" ); }

mkdir -p "$OUT"
rm -f "$SEED"
truncate -s 4M "$SEED"
root_run "$MKFS_VFAT" -n CIDATA "$SEED" >/dev/null

# A new instance id makes cloud-init treat the disk it meets as a first boot.
STAGE="$INSTANCE_SCRATCH/seed"
rm -rf "$STAGE"
mkdir -p "$STAGE"
printf 'instance-id: way-instance-%s\nlocal-hostname: way-instance\n' "$(date +%Y%m%d%H%M%S)" > "$STAGE/meta-data"

MTOOLS_SKIP_CHECK=1
export MTOOLS_SKIP_CHECK
root_run "$MCOPY" -i "$SEED" "$STAGE/meta-data" "$INSTANCE_SEED/user-data" "$INSTANCE_SEED/network-config" ::
root_run "$MMD" -i "$SEED" ::way
root_run "$MCOPY" -o -i "$SEED" "$INSTANCE_GUEST"/* ::way/
echo "mk-seed: $SEED"
