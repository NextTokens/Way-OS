#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the consent card's trusted wording (desktop/prompt/card_state.rs):
# the requester's identity lines, the account-name filter, the deadline line and the
# final state of each way a card ends. The module's own unit tests are built with the
# selected tool root's rustc and run here.
#
#   sh tests/way-prompt/card-state-test.sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
base=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}/card-state-$$
mkdir -p "$base"
export TMPDIR=$base
rustc --edition=2024 -D warnings --test "$WL/desktop/prompt/card_state.rs" -o "$base/card-state"
"$base/card-state" --test-threads=1 > "$base/out" 2>&1 || { cat "$base/out"; exit 1; }
grep -q '^test result: ok\. 7 passed; 0 failed' "$base/out" || { cat "$base/out"; exit 1; }
rm -rf "$base"
echo 'card-state: PASS (7 cases)'
