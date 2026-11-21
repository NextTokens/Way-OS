#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base. Capture the installed files before the builder powers off:
# image/archive.sh for a disk without a boot partition (/boot is a folder of the root file
# system, so the root's archive holds it; there is no boot archive).
set -euo pipefail
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] &&
    grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || exit 2
epoch=$(cat kernel/source-date-epoch)
case "$epoch" in ''|*[!0-9]*) exit 2;; esac
# The disk must be in this base's layout: /boot on the root file system, not a mount of its own.
[ "$(findmnt -n -o SOURCE --target /boot)" = /dev/vda1 ] || exit 2
# The last package change is behind: the image's package configuration is sealed
# (packages/debian.py over packages/guest.py: the exact list again, the archive entries
# disabled, refusals).
python3 -I packages/debian.py seal
export SOURCE_DATE_EPOCH=$epoch
mkdir -p /var/log/journal
# Logrotate may create its excluded runtime status during the builder boot.
# Give its containing directory the same archive time either way.
if [ -d /var/lib/logrotate ]; then
    touch -m -d "@$epoch" /var/lib/logrotate
fi
# Up to the archive, every timer, job and scheduler is still masked and inactive, so none could
# start since the builder's check (guest/scheduler.sh; the boot's journal is removed by then).
sh guest/scheduler.sh masks "$WAY_RESULTS"
archive_mount=$(mktemp -d /run/way-archive.XXXXXX)
mkdir "$archive_mount/root"
mount --bind / "$archive_mount/root"
finish() {
    umount "$archive_mount/root"
    rm "$archive_mount/log-dirs"
    rmdir "$archive_mount/root" "$archive_mount"
}
trap finish EXIT
# A non-recursive bind exposes the source directories hidden by /run, /tmp and the EFI mount
# (/boot/efi), without changing the installed filesystems.
find "$archive_mount/root/var/log" -mindepth 1 -maxdepth 1 -type d \
    -printf 'var/log/%P\0' | LC_ALL=C sort -z > "$archive_mount/log-dirs"
tar --one-file-system --sort=name --numeric-owner --format=posix \
    --pax-option=delete=atime,delete=ctime \
    --mtime="@$epoch" --clamp-mtime --xattrs --acls \
    --exclude-from=archive-excludes \
    -C "$archive_mount/root" -cf - . --no-recursion --null -T "$archive_mount/log-dirs" |
    gzip -n -1 > "$WAY_RESULTS/root.tar.gz"
echo 'WAY-IMAGE deterministic archives complete'
