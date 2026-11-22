#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/env.sh"
: "${TMPDIR:?private signing scratch required}"
: "${SOURCE_DATE_EPOCH:?source date required}"
case "$SOURCE_DATE_EPOCH" in *[!0-9]*) exit 2;; esac
clock=$TMPDIR/way-sign-clock.so
cc -std=gnu11 -O2 -Wall -Wextra -Werror -shared -fPIC \
    "$WL/image/secureboot/fixed-time.c" -o "$clock"
LD_PRELOAD=$clock sbsign "$@"
