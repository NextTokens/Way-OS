#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Private harness copies keep all suites' assertions and isolate their outputs.
# Legacy engine/decision fixtures explicitly enable the test-only raw loader.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export WL_PROJECT_ROOT="$WL" TMPDIR="$WL/local/tmp/way-store"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export CARGO_HOME="$TMPDIR/cargo-home"
# tools/build-kernel.sh refuses a CARGO_HOME that does not exist (rustup would create it).
mkdir -p "$CARGO_HOME"
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out store
export WL_KERNEL_OUT
mkdir -p "$TMPDIR/regressions"
python3 - <<'PY'
import os
import sys
from pathlib import Path
root=Path(os.environ['WL_PROJECT_ROOT'])
sys.path.insert(0,str(root/'tools'))
from rewrite import Rewrites
rw=Rewrites('tests/way-store/regressions.sh')
base=root/'local/tmp/way-store/regressions'
for unit in ['way-lsm','way-audit','way-consent','way-decide','way-engine']:
    dest=base/unit
    dest.mkdir(parents=True,exist_ok=True)
    for name in ['build.sh','run.sh']:
        # Each key names its file: a line meant in both files must match in each, or a stale
        # copy writes into the other suite's scratch (tools/rewrite.py). required=False: a line
        # the file lacks today (the scratch of lsm, audit and consent is named in build.sh only).
        text=(root/'tests'/unit/name).read_text()
        text=rw.line(text,'WL=$(cd ','WL="$WL_PROJECT_ROOT"',key=f'{unit}/{name}: root')
        text=rw.sub(text,f'$WL/local/tmp/{unit}',f'$WL/local/tmp/way-store/regressions/{unit}',key=f'{unit}/{name}: scratch',
                    required=name=='build.sh' or unit in ['way-decide','way-engine'])
        if name=='run.sh':
            text=rw.sub(text,f'$WL/tests/{unit}/build.sh',f'$WL/local/tmp/way-store/regressions/{unit}/build.sh',key=f'{unit}/run.sh: build.sh call')
            text=rw.sub(text,'"$HERE/build.sh"',f'"$WL/local/tmp/way-store/regressions/{unit}/build.sh"',key=f'{unit}/run.sh: build.sh call')
            if unit in ['way-lsm','way-audit']:
                text=rw.sub(text,'export WL_KERNEL_OUT','NAME="way-store-$NAME"\nexport WL_KERNEL_OUT',key=f'{unit}/run.sh: boot name',count=1)
            if unit=='way-engine': text=rw.sub(text,'NAME="way-engine-$MODE"','NAME="way-store-engine-$MODE"',key=f'{unit}/run.sh: boot name',count=1)
            if unit=='way-consent': text=rw.sub(text,'"way-consent-$MODE"','"way-store-consent-$MODE"',key=f'{unit}/run.sh: boot name')
            if unit=='way-decide':
                # Its initramfs is packed under the name, and its boot (vm_boot, label and name) uses it.
                text=rw.sub(text,'" way-decide\n','" way-store-decide\n',key=f'{unit}/run.sh: boot name',count=1)
                text=rw.sub(text,'vm_boot way-decide way-decide ','vm_boot way-store-decide way-store-decide ',
                            key=f'{unit}/run.sh: vm_boot name',count=1)
        if name=='build.sh' and unit in ['way-engine','way-decide']:
            # The guest test and compiled test sources remain unchanged, except
            # for opting its module load into unsigned fixtures in a test build.
            guest=(root/'tests'/unit/'test.sh').read_text()
            guest=rw.sub(guest,'insmod ./way_engine.ko','insmod ./way_engine.ko allow_unverified=1',key=f'{unit}/test.sh: insmod')
            guest=rw.sub(guest,'insmod /lib/modules/way_engine.ko','insmod /lib/modules/way_engine.ko allow_unverified=1',key=f'{unit}/test.sh: insmod')
            if unit=='way-engine':
                # Init preloads these modules before test.sh; reload once so
                # the initial functional pass gets the same explicit opt-in.
                guest=rw.sub(guest,'test) run_tests', 'test) reload 4096 || exit 1; run_tests',count=1)
            (dest/'test.sh').write_text(guest)
            text=rw.sub(text,'"$HERE/test.sh"',f'"$WL/local/tmp/way-store/regressions/{unit}/test.sh"',key=f'{unit}/build.sh: test.sh copy')
            text=rw.sub(text,f'"$WL/tests/{unit}/test.sh"',f'"$WL/local/tmp/way-store/regressions/{unit}/test.sh"',key=f'{unit}/build.sh: test.sh copy')
        # The decide leg's kernel is the store variant this harness exports (WL_KERNEL_OUT);
        # tests/way-decide/build.sh names no configuration to rewrite any more.
        if unit=='way-engine' and name=='build.sh':
            text=rw.sub(text,'$WL/local/build/way-engine/models', '$WL/local/tmp/way-store/regressions/models')
            text=rw.sub(text,'sh "$WL/hosttests/way-engine/run.sh" models', 'sh "$WL/local/tmp/way-store/regressions/engine-host.sh" models')
        (dest/name).write_text(text)
# Run existing model generator with private outputs and Cargo scratch. Never
# rewrite another unit's tracked golden fixtures or shared host build cache.
s=(root/'hosttests/way-engine/run.sh').read_text()
s=rw.line(s,'WL=$(cd ','WL="$WL_PROJECT_ROOT"',key='hosttests/way-engine/run.sh: root')
s=rw.sub(s,'$WL/local/build/hosttests-way-engine', '$WL/local/tmp/way-store/regressions/engine-target')
s=rw.sub(s,'$WL/models/small', '$WL/local/tmp/way-store/regressions/small')
s=rw.sub(s,'$WL/local/build/way-engine/models', '$WL/local/tmp/way-store/regressions/models')
s=rw.sub(s,'cd "$WL/hosttests/way-engine"', 'cd "$WL/local/tmp/way-store/regressions"')
s=rw.sub(s,'toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" "$@"', 'toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" "$@" --manifest-path "$WL/hosttests/way-engine/Cargo.toml"')
# Cargo arguments after -- are program arguments; specify the manifest before run.
s=rw.sub(s,'cargo_ run --offline --quiet --bin mkmodels --', 'toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" run --offline --manifest-path "$WL/hosttests/way-engine/Cargo.toml" --quiet --bin mkmodels --')
rw.check()
(base/'engine-host.sh').write_text(s)
PY
for entry in way-lsm:normal way-audit:notpm way-consent:normal way-decide:normal way-engine:test; do
    unit=${entry%:*}; mode=${entry#*:}
    log="$TMPDIR/regressions/$unit.log"
    status=0
    sh "$TMPDIR/regressions/$unit/run.sh" "$mode" > "$log" 2>&1 || status=$?
    # judge-boot: the judge's own lines, so that a failing boot says which record failed it.
    grep -E '^(WAY-|FAIL|run-vm:|judge-boot:)' "$log" || true
    [ "$status" -eq 0 ] || exit "$status"
done
