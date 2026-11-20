#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs once inside the instance, as root, at the end of its first boot: the
# seed's user-data mounts the seed disk and calls this script from it.
#
# It installs the units that fetch the running kernel's modules and run a
# payload, gives the serial console a login that needs no password, and turns
# cloud-init off for every later boot. tools/instance/prepare.sh judges the
# first boot by the WAY-PREPARED line.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
say() { printf '\nWAY-%s\n' "$*" > /dev/console; }
trap 'say "PREPARE FAILED install.sh stopped early"' EXIT

install -m 755 "$here/way-payload" /usr/local/sbin/way-payload
install -m 644 "$here/way-payload.service" "$here/way-modules.service" /etc/systemd/system/
systemctl enable way-payload.service way-modules.service

# The serial console belongs to whoever runs the virtual machine, so it logs
# in as root without a password. Nothing else in the instance has a password.
mkdir -p /etc/systemd/system/serial-getty@ttyS0.service.d
cat > /etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin root --keep-baud 115200,57600,38400,9600 - $TERM
EOF

# Every later boot starts from this prepared disk: there is no first-boot work
# left for cloud-init, so it does not run again.
touch /etc/cloud/cloud-init.disabled

# ext4 zeroes in the background the inode tables a file system has not zeroed yet (the kernel
# thread ext4lazyinit), one group at a time with a pause of ten times as long after each, from
# a few seconds after the mount on. Both bases' images come with most groups not zeroed, and
# the groups the first boot's grow added are not either. Every later boot starts from this
# disk again, so on a disk left like that every boot did the same zeroing anew, and a request
# of it in flight at an instance's power-off failed ("I/O error, dev vda, sector ...
# op 0x9:(WRITE_ZEROES)"). So it is done here, once, without the pause, and checked: every
# group of every writable ext4 file system must say ITABLE_ZEROED before the disk is kept.
not_zeroed() { dumpe2fs "$1" 2>/dev/null | grep '^Group [0-9]' | grep -vc 'ITABLE_ZEROED' || true; }
findmnt -rn -t ext4 -O rw -o TARGET,SOURCE > /run/way-ext4-mounts
while read -r target source; do
    groups=$(dumpe2fs "$source" 2>/dev/null | grep -c '^Group [0-9]' || true)
    [ "$groups" -gt 0 ] || { say "PREPARE FAILED no group descriptors read from $source"; exit 1; }
    before=$(not_zeroed "$source")
    mount -o remount,init_itable=0 "$target"
    waited=0
    while [ "$(not_zeroed "$source")" -gt 0 ]; do
        [ "$waited" -lt 600 ] || { say "PREPARE FAILED the inode tables of $target are not all zeroed after 600 s"; exit 1; }
        sleep 1
        waited=$((waited + 1))
    done
    say "PREPARE inode tables $target ($source): $groups groups, $before zeroed now, in ${waited}s"
done < /run/way-ext4-mounts
sync

# What the first boot cost, for the record in the serial log.
read -r uptime _ < /proc/uptime
say "PREPARE kernel=$(uname -r) uptime=$uptime"
say "PREPARE root $(df -h --output=size,used,avail / | tail -1)"

trap - EXIT
say "PREPARED"
