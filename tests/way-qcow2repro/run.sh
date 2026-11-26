#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export TMPDIR=$WL/local/tmp/way-qcow2repro
mkdir -p "$TMPDIR"
exec python3 -B tests/way-qcow2repro/selftest.py
