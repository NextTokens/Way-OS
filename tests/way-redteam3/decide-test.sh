#!/bin/sh
# Runs only inside the project QEMU guest.
set -eu
cd /way
insmod ./way_engine.ko allow_unverified=1
insmod ./way_decide.ko
./bind_decide
sleep 2
./rt decide
sleep 3
./bind_decide --check
