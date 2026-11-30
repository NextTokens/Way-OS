#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the host tests of the small-model engine, and regenerate the model files
# and golden vectors the guest tests replay.
#
# Usage: sh hosttests/way-engine/run.sh [test|models|lint]   (default: all three)
#   WL_KERNEL_SRC   kernel tree whose drivers/way/engine is tested
#                   (default: linux/)
# Build output goes to local/build/hosttests-way-engine, generated models to
# local/build/way-engine/models, the old scorers to models/small (tracked).
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
. "$WL/kernel/base.env"
CARGO_TARGET_DIR="${WL_HOSTTESTS_ENGINE_TARGET:-$WL/local/build/hosttests-way-engine}"
CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR CARGO_INCREMENTAL
cd "$WL/hosttests/way-engine"

# The kernel Rust toolchain of the selected tool root (tools/toolroot-bin/cargo-kernel).
cargo_() { toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" "$@"; }

what="${1:-all}"
case "$what" in
test|all)
    # The model files first: one test checks that the tracked ones are current.
    cargo_ run --offline --quiet --bin mkmodels -- "$WL/models/small" "$WL/local/build/way-engine/models"
    cargo_ test --offline --quiet
    ;;
esac
case "$what" in
models)
    cargo_ run --offline --quiet --bin mkmodels -- "$WL/models/small" "$WL/local/build/way-engine/models"
    ;;
esac
case "$what" in
lint|all)
    # The logic files deny unchecked arithmetic and indexing under clippy.
    cargo_ clippy --offline --quiet --all-targets -- -D warnings
    ;;
esac
echo "way-engine hosttests: $what done"
