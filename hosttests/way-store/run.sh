#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR="$WL/local/tmp/way-store"
export CARGO_TARGET_DIR="$TMPDIR/host-target" CARGO_HOME="$TMPDIR/cargo-home"
mkdir -p "$TMPDIR" "$CARGO_HOME"
cd "$TMPDIR"
# The selected Debian tool root supplies the kernel Rust compiler and cargo.
sh "$WL/tools/toolroot-bin/cargo-kernel" test --offline --manifest-path "$WL/hosttests/way-store/Cargo.toml"
sh "$WL/tools/toolroot-bin/cargo-kernel" clippy --offline --manifest-path "$WL/hosttests/way-store/Cargo.toml" --all-targets -- -D warnings
