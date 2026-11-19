#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Executed with sh inside the project guest, never on the host.
set -eu
cd /way
# With the model store in the kernel, the engine refuses models handed over in
# a user buffer, as a product must. These tests load their fixtures that way,
# so they need a test kernel (CONFIG_WAY_ENGINE_TEST, see way-engine.config),
# whose engine has the test-only allow_unverified switch. On a kernel without
# it the module refuses the parameter and is loaded plainly.
insmod ./way_engine.ko allow_unverified=1 2>/dev/null || insmod ./way_engine.ko
insmod ./way_decide.ko
insmod ./decide_probe.ko
./decide_guest
rmmod decide_probe
rmmod way_decide
rmmod way_engine
