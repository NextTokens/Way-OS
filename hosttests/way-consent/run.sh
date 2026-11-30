#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the host tests of the consent tickets: the unit tests inside the
# kernel's logic files and the suites under tests/, then clippy over both.
#
# Usage: sh hosttests/way-consent/run.sh [test|lint]   (default: both)
#   WL_KERNEL_SRC   kernel tree whose security/way/consent is tested
#                   (default: linux/)
# Build output goes to local/build/hosttests-way-consent.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
. "$WL/kernel/base.env"
CARGO_TARGET_DIR="$WL/local/build/hosttests-way-consent"
export CARGO_TARGET_DIR
cd "$WL/hosttests/way-consent"

# The kernel Rust toolchain of the selected tool root (tools/toolroot-bin/cargo-kernel).
cargo_() { toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" "$@"; }

what="${1:-all}"
case "$what" in
test|all)
    cargo_ test --offline --quiet
    ;;
esac
case "$what" in
lint|all)
    # The logic files deny unchecked arithmetic and indexing under clippy.
    cargo_ clippy --offline --quiet --all-targets -- -D warnings
    ;;
esac
echo "way-consent hosttests: $what done"
