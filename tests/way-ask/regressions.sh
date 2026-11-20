#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the existing suites with their payload, compiler and initramfs names
# isolated. Their tests and judge are unmodified; other units run them too.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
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
        text = (root/'tests'/unit/name).read_text()
        lines = text.splitlines()
        lines = ['WL=$WAY_ASK_ROOT' if x.startswith('WL=$(cd ') else x for x in lines]
        text = '\n'.join(lines)+'\n'
        text = rw.sub(text, '$WL/local/tmp/'+unit, str(out))
        text = rw.sub(text, '$WL/tests/'+unit+'/build.sh', str(out/'build.sh'))
        text = rw.sub(text, 'NAME='+unit, 'NAME=way-ask-'+unit, key=unit+': boot name')
        if unit == 'way-consent':
            text = rw.sub(text, '"way-consent-$MODE"', '"way-ask-consent-$MODE"', key=unit+': boot name')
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
