#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only inside the project QEMU guest.
set -eu
cd /way
insmod ./way_engine.ko allow_unverified=1
insmod ./way_decide.ko
./bind_decide
./strict_decide
