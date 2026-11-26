#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run unchanged suite payloads with private copies of their path-only harnesses.
# Avoid overwriting another unit's headers, payload, initramfs or guest logs.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export WL_PROJECT_ROOT="$WL"
export TMPDIR="$WL/local/tmp/way-decide"
mkdir -p "$TMPDIR"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out engine
export WL_KERNEL_OUT
mkdir -p "$TMPDIR/regressions"
python3 - <<'PY'
import os
import sys
from pathlib import Path
root=Path(os.environ['WL_PROJECT_ROOT'])
sys.path.insert(0,str(root/'tools'))
from rewrite import Rewrites
rw=Rewrites('tests/way-decide/regressions.sh')
for unit in ['way-lsm','way-audit','way-consent']:
    dest=root/'local/tmp/way-decide/regressions'/unit
    dest.mkdir(parents=True,exist_ok=True)
    for script in ['build.sh','run.sh']:
        # Each key names its file (tools/rewrite.py); required=False: a line the file lacks today.
        text=(root/'tests'/unit/script).read_text()
        text=rw.line(text,'WL=$(cd ','WL="$WL_PROJECT_ROOT"',key=f'{unit}/{script}: root')
        text=rw.sub(text,f'$WL/local/tmp/{unit}',f'$WL/local/tmp/way-decide/regressions/{unit}',
                    key=f'{unit}/{script}: scratch',required=script=='build.sh')
        if script=='run.sh':
            text=rw.sub(text,f'$WL/tests/{unit}/build.sh',f'$WL/local/tmp/way-decide/regressions/{unit}/build.sh',
                        key=f'{unit}/run.sh: build.sh call',count=1)
            if unit=='way-consent':
                text=rw.sub(text,'"way-consent-$MODE"','"way-decide-consent-$MODE"',key=f'{unit}/run.sh: boot name')
            else:
                text=rw.sub(text,'export WL_KERNEL_OUT','NAME="way-decide-$NAME"\nexport WL_KERNEL_OUT',
                            key=f'{unit}/run.sh: boot name',count=1)
        (dest/script).write_text(text)
rw.check()
PY
for entry in way-lsm:normal way-audit:notpm way-consent:normal; do
    unit=${entry%:*}
    mode=${entry#*:}
    sh "$TMPDIR/regressions/$unit/run.sh" "$mode"
done
