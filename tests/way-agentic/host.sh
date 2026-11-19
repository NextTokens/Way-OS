#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${WL_AGENTIC_TEST_SCRATCH:-$WL/local/tmp/way-agentic} PYTHONDONTWRITEBYTECODE=1
out=${WL_AGENTIC_TEST_OUT:-$WL/local/build/way-agentic}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
for variant in plain san; do
    san=0; [ "$variant" != san ] || san=1
    export WL_AGENTIC_OUT=$out/$variant WL_AGENTIC_SCRATCH=$TMPDIR
    sh services/agentic/build.sh "$variant"
    make -s -C services OUT_ROOT="$out/gate" SAN="$san" EXTRA_CFLAGS=-Werror
    make -s -C tests/way-services OUT_ROOT="$out/gate" SAN="$san" EXTRA_CFLAGS=-Werror
    make -s -C services -f broker/Makefile OUT_ROOT="$out/ask" TEST_MOCK=1 SAN="$san" EXTRA_CFLAGS=-Werror
    python3 tests/way-agentic/host.py "$variant"
done
