#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Existing host assertions, private output/cache/socket directories, no downloads.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
export TMPDIR=$WL/local/tmp/way-auditlog
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
export CARGO_HOME=$TMPDIR/cargo-home CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=8
export CARGO_TARGET_DIR=$TMPDIR/host-target
mkdir -p "$TMPDIR" "$CARGO_HOME"
. "$WL/kernel/base.env"
cd "$TMPDIR"
for unit in way-consent way-engine way-decide way-store; do
    toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" test --offline --manifest-path "$WL/hosttests/$unit/Cargo.toml"
    toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" clippy --offline --manifest-path "$WL/hosttests/$unit/Cargo.toml" --all-targets -- -D warnings
done
WL_SERVICE_TEST_ROOT=$TMPDIR sh "$WL/tests/way-services/run.sh"
# The AI suite runs as it is, with a scratch folder of this suite's (no copy to rewrite).
WAY_ASK_SCRATCH=$WL/local/tmp/way-auditlog/ask sh "$WL/tests/way-ask/run.sh"
echo 'PASS existing host suites and clippy'
