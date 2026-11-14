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

if dmesg | grep -E 'BUG:|WARNING:|Oops:|Call Trace:|RIP: 0010|detected stall|blocked for more than|lockup|panicked at'; then
    echo 'WAY-STORE FAILED kernel warning or worse'
    exit 1
fi
