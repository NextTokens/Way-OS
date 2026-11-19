#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Private harness copies keep all suites' assertions and isolate their outputs.
# Legacy engine/decision fixtures explicitly enable the test-only raw loader.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export WL_PROJECT_ROOT="$WL" TMPDIR="$WL/local/tmp/way-store"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export CARGO_HOME="$TMPDIR/cargo-home"
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out store
export WL_KERNEL_OUT
mkdir -p "$TMPDIR/regressions"
python3 - <<'PY'
import os
from pathlib import Path
root=Path(os.environ['WL_PROJECT_ROOT'])
base=root/'local/tmp/way-store/regressions'
for unit in ['way-lsm','way-audit','way-consent','way-decide','way-engine']:
    dest=base/unit
    dest.mkdir(parents=True,exist_ok=True)
    for name in ['build.sh','run.sh']:
        text=(root/'tests'/unit/name).read_text()
        lines=['WL="$WL_PROJECT_ROOT"' if line.startswith('WL=$(cd ') else line for line in text.splitlines()]
        text='\n'.join(lines)+'\n'
        text=text.replace(f'$WL/local/tmp/{unit}',f'$WL/local/tmp/way-store/regressions/{unit}')
        if name=='run.sh':
            text=text.replace(f'$WL/tests/{unit}/build.sh',f'$WL/local/tmp/way-store/regressions/{unit}/build.sh')
            text=text.replace('"$HERE/build.sh"',f'"$WL/local/tmp/way-store/regressions/{unit}/build.sh"')
            if unit in ['way-lsm','way-audit']:
                text=text.replace('export WL_KERNEL_OUT','NAME="way-store-$NAME"\nexport WL_KERNEL_OUT')
            if unit=='way-engine': text=text.replace('NAME="way-engine-$MODE"','NAME="way-store-engine-$MODE"')
            if unit=='way-consent': text=text.replace('"way-consent-$MODE"','"way-store-consent-$MODE"')
            if unit=='way-decide': text=text.replace('" way-decide\n','" way-store-decide\n')
        if name=='build.sh' and unit in ['way-engine','way-decide']:
            # The guest test and compiled test sources remain unchanged, except
            # for opting its module load into unsigned fixtures in a test build.
            guest=(root/'tests'/unit/'test.sh').read_text()
            guest=guest.replace('insmod ./way_engine.ko','insmod ./way_engine.ko allow_unverified=1')
            guest=guest.replace('insmod /lib/modules/way_engine.ko','insmod /lib/modules/way_engine.ko allow_unverified=1')
            if unit=='way-engine':
                # Init preloads these modules before test.sh; reload once so
                # the initial functional pass gets the same explicit opt-in.
                guest=guest.replace('test) run_tests', 'test) reload 4096 || exit 1; run_tests')
            (dest/'test.sh').write_text(guest)
            text=text.replace('"$HERE/test.sh"',f'"$WL/local/tmp/way-store/regressions/{unit}/test.sh"')
            text=text.replace(f'"$WL/tests/{unit}/test.sh"',f'"$WL/local/tmp/way-store/regressions/{unit}/test.sh"')
        if unit=='way-decide' and name=='build.sh':
            text=text.replace('$WL/kernel/configs/way-decide.config', '$WL/kernel/configs/way-store.config $WL/kernel/configs/way-engine.config $WL/kernel/configs/way-decide.config')
        if unit=='way-engine' and name=='build.sh':
            text=text.replace('$WL/local/build/way-engine/models', '$WL/local/tmp/way-store/regressions/models')
            text=text.replace('sh "$WL/hosttests/way-engine/run.sh" models', 'sh "$WL/local/tmp/way-store/regressions/engine-host.sh" models')
        (dest/name).write_text(text)
# Run existing model generator with private outputs and Cargo scratch. Never
# rewrite another unit's tracked golden fixtures or shared host build cache.
s=(root/'hosttests/way-engine/run.sh').read_text()
s=s.replace('WL=$(cd "$(dirname "$0")/../.." && pwd)','WL="$WL_PROJECT_ROOT"')
s=s.replace('$WL/local/build/hosttests-way-engine', '$WL/local/tmp/way-store/regressions/engine-target')
s=s.replace('$WL/models/small', '$WL/local/tmp/way-store/regressions/small')
s=s.replace('$WL/local/build/way-engine/models', '$WL/local/tmp/way-store/regressions/models')
s=s.replace('cd "$WL/hosttests/way-engine"', 'cd "$WL/local/tmp/way-store/regressions"')
s=s.replace('cargo "+$WL_RUST_TOOLCHAIN" "$@"', 'cargo "+$WL_RUST_TOOLCHAIN" "$@" --manifest-path "$WL/hosttests/way-engine/Cargo.toml"')
# Cargo arguments after -- are program arguments; specify the manifest before run.
s=s.replace('cargo_ run --quiet --bin mkmodels --', 'cargo "+$WL_RUST_TOOLCHAIN" run --offline --manifest-path "$WL/hosttests/way-engine/Cargo.toml" --quiet --bin mkmodels --')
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
