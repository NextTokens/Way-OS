#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# The test needs the attention-key device (unavailable-test.sh), which the image variant's
# kernel has: asked for here, as protocol-run.sh does, not left to the caller's environment.
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
export WL_PROMPT_SCRATCH=${WL_PHRASE_SCRATCH:-$WL/local/tmp/way-phrase}/unavailable
export WL_PROMPT_OUT=$WL/local/build/way-phrase/unavailable-prompt
export TMPDIR=$WL_PROMPT_SCRATCH PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"
payload=$(sh tests/way-prompt/build.sh)
cp tests/way-phrase/unavailable-test.sh "$payload/test.sh"
python3 "$WL/tests/way-phrase/unavailable.py" "$payload"
