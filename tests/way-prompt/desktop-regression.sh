#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Existing desktop judge and assertions, relocated to private build/scratch paths.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export WL_PROMPT_SOURCE_ROOT=$WL
mkdir -p "$TMPDIR/desktop"
python3 - <<'PY'
from pathlib import Path
import os
import sys
root = Path(os.environ['WL_PROMPT_SOURCE_ROOT'])
sys.path.insert(0, str(root / 'tools'))
from rewrite import Rewrites
rw = Rewrites('tests/way-prompt/desktop-regression.sh')
stage = Path(os.environ['TMPDIR']) / 'desktop'
relative = stage.relative_to(root)
output = os.environ.get('WL_PROMPT_DESKTOP_OUT', 'local/build/way-prompt-desktop')
for source, target in [('desktop/build.sh', 'desktop-build.sh'),
                       ('tests/way-desktop/build.sh', 'suite-build.sh'),
                       ('tests/way-desktop/run.sh', 'run.sh'),
                       ('tests/way-desktop/drive.py', 'drive.py')]:
    text = (root / source).read_text()
    text = '\n'.join('WL=$WL_PROMPT_SOURCE_ROOT' if line.startswith('WL=$(cd ') else line
                     for line in text.splitlines()) + '\n'
    text = rw.sub(text, 'ROOT = Path(os.path.abspath(__file__)).parents[2]',
                        "ROOT = Path(os.environ['WL_PROMPT_SOURCE_ROOT'])")
    text = rw.sub(text, 'local/tmp/way-desktop', str(relative))
    text = rw.sub(text, 'local/build/way-desktop', output)
    text = rw.sub(text, '$WL/desktop/build.sh', '$TMPDIR/desktop-build.sh')
    text = rw.sub(text, '$WL/tests/way-desktop/build.sh', '$TMPDIR/suite-build.sh')
    text = rw.sub(text, '$WL/tests/way-desktop/drive.py', '$TMPDIR/drive.py')
    (stage / target).write_text(text)
rw.check()
PY
sh "$TMPDIR/desktop/run.sh"
