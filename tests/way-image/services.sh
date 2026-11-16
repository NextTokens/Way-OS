#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Existing W1 assertions and broker scenarios, with private drivers and outputs.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export WAY_IMAGE_ROOT=$WL WAY_IMAGE_WORK=$WL/local/tmp/way-image/services-$$
export TMPDIR=$WAY_IMAGE_WORK
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" image)}
export WL_KERNEL_OUT
mkdir -p "$TMPDIR"
python3 - <<'PY'
import os
from pathlib import Path
root, work = map(Path, (os.environ['WAY_IMAGE_ROOT'], os.environ['WAY_IMAGE_WORK']))
s = (root / 'tests/way-w1/build.sh').read_text()
s = s.replace('WL=$(cd "$(dirname "$0")/../.." && pwd)', 'WL="$WAY_IMAGE_ROOT"')
s = s.replace('$WL/local/tmp/way-w1', '$WAY_IMAGE_WORK/w1')
s = s.replace('BACKEND=kernel KERNEL_SRC=', 'BACKEND=kernel OUT="$WAY_IMAGE_WORK/w1-build" KERNEL_SRC=')
s = s.replace('"$WL"/local/build/way-services/kernel/bin/*', '"$WAY_IMAGE_WORK"/w1-build/bin/*')
s = s.replace('HEADERS=$WL/local/build/way-services/kernel/include', 'HEADERS=$WAY_IMAGE_WORK/w1-build/include')
(work / 'w1-build.sh').write_text(s)
s = (root / 'tests/way-ask/run.sh').read_text()
s = s.replace('root=$(cd "$(dirname "$0")/../.." && pwd)', 'root="$WAY_IMAGE_ROOT"')
s = s.replace('$root/local/tmp/way-ask/run-$$', '$WAY_IMAGE_WORK/ask')
s = s.replace('way-ask SAN="$san"', 'way-ask OUT_ROOT="$WAY_IMAGE_WORK/ask-build" SAN="$san"')
s = s.replace('$root/local/build/way-ask/$variant/bin', '$WAY_IMAGE_WORK/ask-build/$variant/bin')
(work / 'ask.sh').write_text(s)
PY
payload=$(sh "$TMPDIR/w1-build.sh")
sh "$WL/tools/instance/run-instance.sh" "$payload" > "$TMPDIR/w1.log" 2>&1 || { cat "$TMPDIR/w1.log"; exit 1; }
sh "$TMPDIR/ask.sh" > "$TMPDIR/ask.log" 2>&1 || { cat "$TMPDIR/ask.log"; exit 1; }
grep -E 'PASS|VERIFIED' "$TMPDIR/w1.log" "$TMPDIR/ask.log"
echo "way-image services: PASS ($TMPDIR)"
