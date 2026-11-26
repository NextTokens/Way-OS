#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host self-test of the preview root's package rules; no guest, no lock.
#   sh tests/way-packages/run.sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export TMPDIR=$WL/local/tmp/way-packages
mkdir -p "$TMPDIR"
exec python3 -B tests/way-packages/selftest.py
