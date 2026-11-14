#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the existing suites with their payload, compiler and initramfs names
# isolated. Their tests and judge are unmodified; other units run them too.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
export WAY_ASK_ROOT="$root"
work="$root/local/tmp/way-ask/regressions-$$"
mkdir -p "$work"
export TMPDIR="$work"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$root/.worktrees/way-ask}
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$root/local/build/kernel-way-ask}
python3 - "$root" "$work" <<'PY'
from pathlib import Path
import sys
root, work = map(Path, sys.argv[1:])
for unit in ('way-lsm', 'way-audit', 'way-consent'):
    out = work/unit
    out.mkdir()
    for name in ('build.sh','run.sh'):
        text = (root/'tests'/unit/name).read_text()
        lines = text.splitlines()
        lines = ['WL=$WAY_ASK_ROOT' if x.startswith('WL=$(cd ') else x for x in lines]
        text = '\n'.join(lines)+'\n'
        text = text.replace('$WL/local/tmp/'+unit, str(out))
        text = text.replace('$WL/tests/'+unit+'/build.sh', str(out/'build.sh'))
        text = text.replace('NAME='+unit, 'NAME=way-ask-'+unit)
        text = text.replace('"way-consent-$MODE"', '"way-ask-consent-$MODE"')
        (out/name).write_text(text)
PY
sh "$work/way-lsm/run.sh" normal
sh "$work/way-audit/run.sh" notpm
sh "$work/way-consent/run.sh" normal
echo "PASS existing suites on way-ask (isolated drivers: $work)"
