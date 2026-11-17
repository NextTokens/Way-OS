#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Only the project guest's init calls this entry point.
set -eu
cd /way
case=$(cat case)
case "$case" in
decide-*)
    insmod ./way_engine.ko allow_unverified=1
    insmod ./way_decide.ko
    ./decide "${case#decide-}"
    ;;
consent-*) ./consent "${case#consent-}" ;;
peer|routes|actor|audit) "./$case" ;;
*) exit 2 ;;
esac
