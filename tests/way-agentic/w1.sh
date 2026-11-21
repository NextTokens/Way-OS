#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-agentic
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
python3 - "$WL" "$TMPDIR" <<'PY'
from pathlib import Path
import sys
r,w=map(Path,sys.argv[1:])
sys.path.insert(0,str(r/'tools'))
from rewrite import Rewrites
rw=Rewrites('tests/way-agentic/w1.sh')
s=rw.sub((r/'tests/way-w1/build.sh').read_text(),'WL=$(cd "$(dirname "$0")/../.." && pwd)',f'WL="{r}"')
s=rw.sub(s,'$WL/local/tmp/way-w1','$WL/local/tmp/way-agentic/w1')
s=rw.sub(s,'BACKEND=kernel KERNEL_SRC=','BACKEND=kernel OUT="$WL/local/build/way-agentic/existing-w1" KERNEL_SRC=')
s=rw.sub(s,'"$WL"/local/build/way-services/kernel/bin/*','"$WL"/local/build/way-agentic/existing-w1/bin/*')
s=rw.sub(s,'HEADERS=$WL/local/build/way-services/kernel/include','HEADERS=$WL/local/build/way-agentic/existing-w1/include')
rw.check()
(w/'w1-build.sh').write_text(s)
PY
payload=$(sh "$TMPDIR/w1-build.sh")
sh "$WL/tools/instance/run-instance.sh" "$payload"
