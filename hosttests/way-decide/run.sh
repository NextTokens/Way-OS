#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
export TMPDIR="$WL/local/tmp/way-decide"
export CARGO_TARGET_DIR="$TMPDIR/host-target" CARGO_HOME="$TMPDIR/cargo-home"
mkdir -p "$TMPDIR" "$CARGO_HOME"
cd "$TMPDIR"
# The selected Debian tool root supplies the kernel Rust compiler and cargo.
toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" test --offline --manifest-path "$WL/hosttests/way-decide/Cargo.toml"
toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" clippy --offline --manifest-path "$WL/hosttests/way-decide/Cargo.toml" --all-targets -- -D warnings
