#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Everything in this file runs only in the QEMU guest.
set -eu
cd /way
mkdir -p /models /sys/fs/cgroup
mount -t cgroup2 none /sys/fs/cgroup
mount -t ext4 -o loop models.ext4 /models
insmod ./way_engine.ko
insmod ./way_decide.ko
./store_guest
rmmod way_decide
rmmod way_engine
umount /models
