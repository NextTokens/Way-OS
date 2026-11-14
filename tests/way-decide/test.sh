#!/bin/sh
# Executed with sh inside the project guest, never on the host.
set -eu
cd /way
insmod ./way_engine.ko
insmod ./way_decide.ko
insmod ./decide_probe.ko
./decide_guest
rmmod decide_probe
rmmod way_decide
rmmod way_engine
