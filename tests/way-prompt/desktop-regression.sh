#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Existing desktop judge and assertions, relocated to private build/scratch paths.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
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
# Which rewrite each file carries today: its key names the file, and it must match there
# (tools/rewrite.py); in the other files it is applied with no claim.
NEED = {'desktop/build.sh': {'root', 'scratch', 'build'},
        'tests/way-desktop/build.sh': {'root', 'scratch', 'build', 'desktop build'},
        'tests/way-desktop/run.sh': {'root', 'scratch', 'suite build', 'drive'},
        'tests/way-desktop/drive.py': {'ROOT'}}
for source, target in [('desktop/build.sh', 'desktop-build.sh'),
                       ('tests/way-desktop/build.sh', 'suite-build.sh'),
                       ('tests/way-desktop/run.sh', 'run.sh'),
                       ('tests/way-desktop/drive.py', 'drive.py')]:
    need = NEED[source]
    text = (root / source).read_text()
    if 'root' in need:
        text = rw.line(text, 'WL=$(cd ', 'WL=$WL_PROMPT_SOURCE_ROOT', key=f'{source}: root')
    for what, old, new in [('ROOT', 'ROOT = Path(os.path.abspath(__file__)).parents[2]',
                            "ROOT = Path(os.environ['WL_PROMPT_SOURCE_ROOT'])"),
                           ('scratch', 'local/tmp/way-desktop', str(relative)),
                           ('build', 'local/build/way-desktop', output),
                           ('desktop build', '$WL/desktop/build.sh', '$TMPDIR/desktop-build.sh'),
                           ('suite build', '$WL/tests/way-desktop/build.sh', '$TMPDIR/suite-build.sh'),
                           ('drive', '$WL/tests/way-desktop/drive.py', '$TMPDIR/drive.py')]:
        text = rw.sub(text, old, new, key=f'{source}: {what}', required=what in need)
    (stage / target).write_text(text)
rw.check()
PY
sh "$TMPDIR/desktop/run.sh"
