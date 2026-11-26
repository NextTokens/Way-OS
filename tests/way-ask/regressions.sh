#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the existing suites with their payload, compiler and initramfs names
# isolated. Their tests and judge are unmodified; other units run them too.
set -eu
root=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); root=${root%?}; root=${root%?}
export WAY_ASK_ROOT="$root"
work="${WAY_ASK_SCRATCH:-$root/local/tmp/way-ask}/regressions-$$"
mkdir -p "$work"
export TMPDIR="$work"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$root/linux}
WL=$root
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
python3 - "$root" "$work" <<'PY'
from pathlib import Path
import sys
root, work = map(Path, sys.argv[1:])
sys.path.insert(0, str(root / 'tools'))
from rewrite import Rewrites
rw = Rewrites('tests/way-ask/regressions.sh')
for unit in ('way-lsm', 'way-audit', 'way-consent'):
    out = work/unit
    out.mkdir()
    for name in ('build.sh','run.sh'):
        # Each key names its file: a line meant in one file must match there (tools/rewrite.py).
        # A rewrite of a line the file lacks today is applied with no claim (required=False).
        run = name == 'run.sh'
        text = (root/'tests'/unit/name).read_text()
        text = rw.line(text, 'WL=$(cd ', 'WL=$WAY_ASK_ROOT', key=f'{unit}/{name}: root')
        text = rw.sub(text, '$WL/local/tmp/'+unit, str(out), key=f'{unit}/{name}: scratch', required=not run)
        text = rw.sub(text, '$WL/tests/'+unit+'/build.sh', str(out/'build.sh'),
                      key=f'{unit}/{name}: build.sh call', count=1 if run else None, required=run)
        text = rw.sub(text, 'NAME='+unit, 'NAME=way-ask-'+unit, key=f'{unit}/{name}: boot name',
                      required=run and unit != 'way-consent')
        if unit == 'way-consent':
            text = rw.sub(text, '"way-consent-$MODE"', '"way-ask-consent-$MODE"',
                          key=f'{unit}/{name}: boot name', required=run)
        (out/name).write_text(text)
rw.check()
PY
check_space() {
    df -h "$root"
    used=$(df -P "$root" | awk 'NR==2 {gsub(/%/, "", $5); print $5}')
    [ "$used" -le 85 ] || { echo 'regressions: disk above 85%; stopping' >&2; exit 1; }
}
check_space
sh "$work/way-lsm/run.sh" normal
check_space
sh "$work/way-audit/run.sh" notpm
check_space
sh "$work/way-consent/run.sh" normal
echo "PASS existing suites on way-ask (isolated drivers: $work)"
