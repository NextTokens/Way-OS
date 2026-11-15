#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. Capture the installed files before the builder powers off.
set -euo pipefail
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] &&
    grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || exit 2
epoch=$(cat kernel/source-date-epoch)
case "$epoch" in ''|*[!0-9]*) exit 2;; esac
export SOURCE_DATE_EPOCH=$epoch
. kernel/repro-ids
old_root_uuid=$(blkid -s UUID -o value /dev/vda1)
old_boot_uuid=$(grub-probe --target=fs_uuid /boot/grub)
# The base image also carries old EFI GRUB modules in /boot. Their embedded
# load.cfg UUID must follow the rebuilt boot filesystem even in the BIOS image.
python3 - "$old_root_uuid" "$root_uuid" "$old_boot_uuid" "$boot_uuid" <<'PY'
from pathlib import Path
import sys

old_root, new_root, old_boot, new_boot = (value.encode('ascii') for value in sys.argv[1:])
for name in ('core.efi', 'grub.efi', 'load.cfg'):
    path = Path('/boot/grub/x86_64-efi') / name
    if path.is_file():
        data = path.read_bytes()
        replaced = data.replace(old_root, new_root).replace(old_boot, new_boot)
        if replaced != data:
            path.write_bytes(replaced)
PY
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
    -printf 'var/log/%P\0' > "$archive_mount/log-dirs"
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
