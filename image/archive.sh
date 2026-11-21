#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. Capture the installed files before the builder powers off.
set -euo pipefail
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] &&
    grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || exit 2
epoch=$(cat kernel/source-date-epoch)
case "$epoch" in ''|*[!0-9]*) exit 2;; esac
# The last package change is behind: the image's package configuration is sealed
# (packages/guest.py: the exact list again, the archive entry disabled, refusals).
python3 -I packages/guest.py seal
export SOURCE_DATE_EPOCH=$epoch
. kernel/repro-ids
old_root_uuid=$(blkid -s UUID -o value /dev/vda1)
old_boot_uuid=$(grub-probe --target=fs_uuid /boot/grub)
# Keep the guest's original files for the fidelity comparison. The offline
# normalizer updates UUID references in GRUB binaries after that comparison.
# The guest writes these records from boot and shutdown activity. They contain
# no installed program state and are recreated on the first installed boot.
# Keep package-owned log directories with their ownership and modes.
# Ubuntu Pro APT indexes are fetched independently on each builder run.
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
mkdir "$archive_mount/root" "$archive_mount/boot"
mount --bind / "$archive_mount/root"
mount --bind /boot "$archive_mount/boot"
finish() {
    umount "$archive_mount/boot"
    umount "$archive_mount/root"
    rm "$archive_mount/log-dirs"
    rmdir "$archive_mount/boot" "$archive_mount/root" "$archive_mount"
}
trap finish EXIT
# A non-recursive bind exposes the source directories hidden by /boot, /run,
# /tmp and the EFI mount, without changing the installed filesystems.
find "$archive_mount/root/var/log" -mindepth 1 -maxdepth 1 -type d \
    -printf 'var/log/%P\0' | LC_ALL=C sort -z > "$archive_mount/log-dirs"
tar --one-file-system --sort=name --numeric-owner --format=posix \
    --pax-option=delete=atime,delete=ctime \
    --mtime="@$epoch" --clamp-mtime --xattrs --acls \
    --exclude-from=archive-excludes \
    -C "$archive_mount/root" -cf - . --no-recursion --null -T "$archive_mount/log-dirs" |
    gzip -n -1 > "$WAY_RESULTS/root.tar.gz"
tar --one-file-system --sort=name --numeric-owner --format=posix \
    --pax-option=delete=atime,delete=ctime \
    --mtime="@$epoch" --clamp-mtime --xattrs --acls \
    -C "$archive_mount/boot" -cf - . | gzip -n -1 > "$WAY_RESULTS/boot.tar.gz"
echo 'WAY-IMAGE deterministic archives complete'
