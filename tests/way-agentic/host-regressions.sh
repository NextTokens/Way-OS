#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-agentic
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/.worktrees/way-agentic}
export CARGO_HOME=$TMPDIR/cargo-home CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=8
export CARGO_TARGET_DIR=$TMPDIR/host-target
mkdir -p "$CARGO_HOME"
. "$WL/kernel/base.env"
cd "$TMPDIR"
for unit in way-consent way-engine way-decide way-store; do
 cargo "+$WL_RUST_TOOLCHAIN" test --offline --manifest-path "$WL/hosttests/$unit/Cargo.toml"
 cargo "+$WL_RUST_TOOLCHAIN" clippy --offline --manifest-path "$WL/hosttests/$unit/Cargo.toml" --all-targets -- -D warnings
done
# Preserve all assertions; substitute private paths only.
python3 - "$WL" "$TMPDIR" <<'PY'
from pathlib import Path
import sys
r,w=map(Path,sys.argv[1:])
s=(r/'tests/way-services/run.sh').read_text()
s=s.replace('here=$(cd "$(dirname "$0")" && pwd)',f'here="{r}/tests/way-services"')
s=s.replace('make -C "$1"','make -C "$1" OUT_ROOT="$root/local/build/way-agentic/existing-gate"')
s=s.replace('$root/local/build/way-services/$variant','$root/local/build/way-agentic/existing-gate/$variant')
(w/'services-host.sh').write_text(s)
s=(r/'tests/way-ask/run.sh').read_text().replace('root=$(cd "$(dirname "$0")/../.." && pwd)',f'root="{r}"')
s=s.replace('$root/local/tmp/way-ask/run-$$','$root/local/tmp/way-agentic/a-$$')
s=s.replace('way-ask SAN="$san"','way-ask OUT_ROOT="$root/local/build/way-agentic/existing-ask" SAN="$san"')
s=s.replace('$root/local/build/way-ask/$variant/bin','$root/local/build/way-agentic/existing-ask/$variant/bin')
(w/'ask-host.sh').write_text(s)
PY
WL_SERVICE_TEST_ROOT=$TMPDIR sh "$TMPDIR/services-host.sh"
sh "$TMPDIR/ask-host.sh"
echo 'PASS existing host suites and clippy'
