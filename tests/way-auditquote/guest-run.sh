#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ -d /way/payload ] || exit 1
if [ "$(cat /way/payload/mode 2>/dev/null)" != replay-forge ]; then
    [ -c /dev/way ] || exit 1
fi
exec sh /way/payload/test.sh
