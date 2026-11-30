#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
export TMPDIR=$WL/local/tmp/way-agentic
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
export CARGO_HOME=$TMPDIR/cargo-home CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=8
export CARGO_TARGET_DIR=$TMPDIR/host-target
mkdir -p "$CARGO_HOME"
. "$WL/kernel/base.env"
cd "$TMPDIR"
for unit in way-consent way-engine way-decide way-store; do
 toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" test --offline --manifest-path "$WL/hosttests/$unit/Cargo.toml"
 toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" clippy --offline --manifest-path "$WL/hosttests/$unit/Cargo.toml" --all-targets -- -D warnings
done
# Preserve all assertions; substitute private paths only. Every rewrite must match
# (tools/rewrite.py); the AI suite takes its folders from the environment and is not copied.
python3 - "$WL" "$TMPDIR" <<'PY'
from pathlib import Path
import sys
r,w=map(Path,sys.argv[1:])
sys.path.insert(0,str(r/'tools'))
from rewrite import Rewrites
rw=Rewrites('tests/way-agentic/host-regressions.sh')
s=(r/'tests/way-services/run.sh').read_text()
s=rw.sub(s,'here=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); here=${here%?}; here=${here%?}',f'here="{r}/tests/way-services"')
s=rw.sub(s,'make -C "$1"','make -C "$1" OUT_ROOT="$root/local/build/way-agentic/existing-gate"')
s=rw.sub(s,'$root/local/build/way-services/$variant','$root/local/build/way-agentic/existing-gate/$variant')
rw.check()
(w/'services-host.sh').write_text(s)
PY
WL_SERVICE_TEST_ROOT=$TMPDIR sh "$TMPDIR/services-host.sh"
WAY_ASK_SCRATCH=$TMPDIR/ask WAY_ASK_OUT_ROOT=$WL/local/build/way-agentic/existing-ask sh "$WL/tests/way-ask/run.sh"
echo 'PASS existing host suites and clippy'
