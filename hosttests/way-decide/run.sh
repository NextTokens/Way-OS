#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR="$WL/local/tmp/way-decide"
export CARGO_TARGET_DIR="$TMPDIR/host-target" CARGO_HOME="$TMPDIR/cargo-home"
mkdir -p "$TMPDIR" "$CARGO_HOME"
cd "$TMPDIR"
cargo +1.93.1 test --offline --manifest-path "$WL/hosttests/way-decide/Cargo.toml"
cargo +1.93.1 clippy --offline --manifest-path "$WL/hosttests/way-decide/Cargo.toml" --all-targets -- -D warnings
