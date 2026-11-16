#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-agentic
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" instance)}
export WL_KERNEL_OUT
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
python3 - "$WL" "$TMPDIR" <<'PY'
from pathlib import Path
import sys
r,w=map(Path,sys.argv[1:])
s=(r/'tests/way-w1/build.sh').read_text().replace('WL=$(cd "$(dirname "$0")/../.." && pwd)',f'WL="{r}"')
s=s.replace('$WL/local/tmp/way-w1','$WL/local/tmp/way-agentic/w1')
s=s.replace('BACKEND=kernel KERNEL_SRC=','BACKEND=kernel OUT="$WL/local/build/way-agentic/existing-w1" KERNEL_SRC=')
s=s.replace('"$WL"/local/build/way-services/kernel/bin/*','"$WL"/local/build/way-agentic/existing-w1/bin/*')
s=s.replace('HEADERS=$WL/local/build/way-services/kernel/include','HEADERS=$WL/local/build/way-agentic/existing-w1/include')
(w/'w1-build.sh').write_text(s)
PY
payload=$(sh "$TMPDIR/w1-build.sh")
sh "$WL/tools/instance/run-instance.sh" "$payload"
