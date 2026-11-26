#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export WL_PROMPT_SCRATCH=${WL_PROMPT_SCRATCH:-${TMPDIR:-$WL/local/tmp/way-sak}}
export WL_PROMPT_OUT=${WL_PROMPT_OUT:-$WL/local/build/way-sak-prompt}
mkdir -p "$WL_PROMPT_SCRATCH"
payload=$(sh "$WL/tests/way-prompt/build.sh")
cp "$WL/tests/way-sak/test.sh" "$payload/test.sh"
cp "$WL/tests/way-sak/session-control-retry.sh" "$payload/session-control-retry.sh"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror "$WL/tests/way-sak/inject.c" -o "$payload/bin/sak-inject"
printf '%s\n' "$payload"
