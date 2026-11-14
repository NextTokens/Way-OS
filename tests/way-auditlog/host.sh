#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditlog}
mkdir -p "$TMPDIR"
OUT=${WL_AUDITLOG_OUT:-$WL/local/build/way-auditlog}
make -C "$WL/services/auditlog" OUT="$OUT"
python3 "$WL/tests/way-auditlog/host.py" "$OUT/way-auditlog" "$TMPDIR/host-$$"
