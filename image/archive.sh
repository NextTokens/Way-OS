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
# The guest writes these records from boot and shutdown activity. They contain
# no installed program state and are recreated on the first installed boot.
# Keep the empty journal directory for the installed service and path scanner.
# Ubuntu Pro APT indexes are fetched independently on each builder run.
mkdir -p /var/log/journal
tar --one-file-system --sort=name --numeric-owner --format=gnu \
    --pax-option=delete=atime,delete=ctime \
    --mtime="@$epoch" --clamp-mtime --xattrs --acls \
    --exclude='./var/log/*' --exclude='./var/cache/ldconfig/aux-cache' \
    --exclude='./var/lib/NetworkManager/timestamps' \
    --exclude='./var/lib/chrony/*' \
    --exclude='./var/lib/systemd/random-seed' \
    --exclude='./var/lib/systemd/timers/*' \
    --exclude='./var/lib/ubuntu-advantage/apt-esm/var/cache/apt/*' \
    --exclude='./var/lib/ubuntu-advantage/apt-esm/var/lib/apt/lists/*' \
    --exclude='./var/tmp/systemd-private-*' \
    -C / -cf - . --no-recursion var/log/journal |
    gzip -n -1 > "$WAY_RESULTS/root.tar.gz"
tar --one-file-system --sort=name --numeric-owner --format=gnu \
    --pax-option=delete=atime,delete=ctime \
    --mtime="@$epoch" --clamp-mtime --xattrs --acls \
    -C /boot -cf - . | gzip -n -1 > "$WAY_RESULTS/boot.tar.gz"
echo 'WAY-IMAGE deterministic archives complete'
