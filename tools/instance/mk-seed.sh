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
# mcopy and mmd are the selected tool root's mtools (tools/toolroot-select.sh), by path, never
# the machine's: a clean Debian machine has no mtools (the tool root carries them). A tool root
# without them stops the seed before anything is written, with the fetcher's line.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$WL/tools/instance"
. "$HERE/base.sh"
OUT="$INSTANCE_OUT"
SEED="$OUT/seed.img"

fail() { echo "mk-seed: $*" >&2; exit 1; }
PATH="$PATH:/usr/sbin:/sbin"
command -v mkfs.vfat >/dev/null 2>&1 || fail "mkfs.vfat is not on this machine"
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
mtools_program() { # <name>: the selected tool root's <name>, by its physical path inside that root
    _mt=$(toolroot_program "usr/bin/$1" "$1 (mtools)") || exit 1
    _mt_real=$(readlink -f -- "$_mt") || fail "$_mt cannot be resolved"
    case "$_mt_real" in
    "$WL_TOOLROOT_SELECTED"/*) printf '%s\n' "$_mt" ;;
    *) fail "$_mt resolves to $_mt_real, outside the selected tool root $WL_TOOLROOT_SELECTED: refused" ;;
    esac
}
MCOPY=$(mtools_program mcopy) || exit 1
MMD=$(mtools_program mmd) || exit 1

mkdir -p "$OUT"
rm -f "$SEED"
truncate -s 4M "$SEED"
mkfs.vfat -n CIDATA "$SEED" >/dev/null

# A new instance id makes cloud-init treat the disk it meets as a first boot.
STAGE="$INSTANCE_SCRATCH/seed"
rm -rf "$STAGE"
mkdir -p "$STAGE"
printf 'instance-id: way-instance-%s\nlocal-hostname: way-instance\n' "$(date +%Y%m%d%H%M%S)" > "$STAGE/meta-data"

MTOOLS_SKIP_CHECK=1
export MTOOLS_SKIP_CHECK
"$MCOPY" -i "$SEED" "$STAGE/meta-data" "$INSTANCE_SEED/user-data" "$INSTANCE_SEED/network-config" ::
"$MMD" -i "$SEED" ::way
"$MCOPY" -o -i "$SEED" "$INSTANCE_GUEST"/* ::way/
echo "mk-seed: $SEED"
