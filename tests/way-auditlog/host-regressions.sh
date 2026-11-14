#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Existing host assertions, private output/cache/socket directories, no downloads.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-auditlog
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
export CARGO_HOME=$TMPDIR/cargo-home CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=8
export CARGO_TARGET_DIR=$TMPDIR/host-target
mkdir -p "$TMPDIR" "$CARGO_HOME"
. "$WL/kernel/base.env"
cd "$TMPDIR"
for unit in way-consent way-engine way-decide way-store; do
    cargo "+$WL_RUST_TOOLCHAIN" test --offline --manifest-path "$WL/hosttests/$unit/Cargo.toml"
    cargo "+$WL_RUST_TOOLCHAIN" clippy --offline --manifest-path "$WL/hosttests/$unit/Cargo.toml" --all-targets -- -D warnings
done
WL_SERVICE_TEST_ROOT=$TMPDIR sh "$WL/tests/way-services/run.sh"
# The ask harness hardcodes its scratch directory; isolate that path in a local
# copy of the driver only, leaving scenarios and assertions untouched.
python3 - "$WL" "$TMPDIR" <<'PY'
from pathlib import Path
import sys
root, work = map(Path, sys.argv[1:])
s = (root/'tests/way-ask/run.sh').read_text()
s = s.replace('root=$(cd "$(dirname "$0")/../.." && pwd)', 'root=$WL_AUDITLOG_ROOT')
s = s.replace('$root/local/tmp/way-ask', '$root/local/tmp/way-auditlog/ask')
(work/'ask-host.sh').write_text(s)
PY
WL_AUDITLOG_ROOT=$WL sh "$TMPDIR/ask-host.sh"
echo 'PASS existing host suites and clippy'
