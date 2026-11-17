#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Keep the older attack battery on the short fixture that meets its 200 ms deadline.
set -eu
cd /way
insmod ./way_engine.ko allow_unverified=1
insmod ./way_decide.ko
./bind_decide
sleep 2 # The legacy past-deadline fixture subtracts one second from uptime.
./rt decide
