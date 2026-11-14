#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-auditlog
mkdir -p "$TMPDIR"
make -C "$WL/services/auditlog"
python3 "$WL/tests/way-auditlog/host.py" "$WL/local/build/way-auditlog/way-auditlog" "$TMPDIR/host-$$"
