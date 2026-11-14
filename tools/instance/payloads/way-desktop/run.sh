#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
exec sh /way/payload/test.sh
