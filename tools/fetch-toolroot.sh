#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetch and unpack the Debian host tool root into local/toolroot-debian from the
# pinned Debian snapshot indexes. Nothing is installed on the host and no root is
# needed; env.sh selects this root by default. The earlier local/toolroot is never
# modified. Run: sh tools/fetch-toolroot.sh
set -eu

WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
exec python3 -B "$WL/tools/fetch-toolroot.py" "$@"
