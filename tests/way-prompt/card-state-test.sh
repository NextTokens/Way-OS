#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the consent card's trusted wording and its endings
# (desktop/prompt/card_state.rs, card_exit.rs): the requester's identity lines, the
# account-name filter, the deadline line, the PENDING rule over the plane and the kernel
# ticket, and one final state for each way a card ends (a failed setup, a final frame
# that cannot be written, SIGTERM). The modules' own unit tests are built with the
# selected tool root's rustc and run here.
#
#   sh tests/way-prompt/card-state-test.sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
base=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}/card-state-$$
mkdir -p "$base"
export TMPDIR=$base
# The two modules as the presenter's crate holds them (desktop/prompt/main.rs: mod card_state,
# mod card_exit), without the C seam the rest of main.rs needs.
printf '#![allow(dead_code)]\n#[path = "%s"] mod card_state;\n#[path = "%s"] mod card_exit;\n' \
    "$WL/desktop/prompt/card_state.rs" "$WL/desktop/prompt/card_exit.rs" > "$base/root.rs"
toolroot_sh "$WL/tools/toolroot-bin/rustc" --edition=2024 -D warnings --test "$base/root.rs" -o "$base/card-state"
"$base/card-state" --test-threads=1 > "$base/out" 2>&1 || { cat "$base/out"; exit 1; }
grep -q '^test result: ok\. 11 passed; 0 failed' "$base/out" || { cat "$base/out"; exit 1; }
rm -rf "$base"
echo 'card-state: PASS (11 cases)'
