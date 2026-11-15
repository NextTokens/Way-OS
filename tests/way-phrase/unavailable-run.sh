#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_PROMPT_SCRATCH=${WL_PHRASE_SCRATCH:-$WL/local/tmp/way-phrase}/unavailable
export WL_PROMPT_OUT=$WL/local/build/way-phrase/unavailable-prompt
export TMPDIR=$WL_PROMPT_SCRATCH PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"
payload=$(sh tests/way-prompt/build.sh)
cp tests/way-phrase/unavailable-test.sh "$payload/test.sh"
python3 tests/way-phrase/unavailable.py "$payload"
