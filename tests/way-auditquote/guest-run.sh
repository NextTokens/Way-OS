#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ -c /dev/way ] && [ -d /way/payload ] || exit 1
exec sh /way/payload/test.sh
