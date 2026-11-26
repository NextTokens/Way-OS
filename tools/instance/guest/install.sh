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

here=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); here=${here%?}; here=${here%?}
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

# Every inode table of every writable ext4 file system zeroed now, once (itables.sh says why).
. "$here/itables.sh"
findmnt -rn -t ext4 -O rw -o TARGET,SOURCE > /run/way-ext4-mounts
zero_inode_tables /run/way-ext4-mounts 600 || exit 1
sync

# What the first boot cost, for the record in the serial log.
read -r uptime _ < /proc/uptime
say "PREPARE kernel=$(uname -r) uptime=$uptime"
say "PREPARE root $(df -h --output=size,used,avail / | tail -1)"

trap - EXIT
say "PREPARED"
