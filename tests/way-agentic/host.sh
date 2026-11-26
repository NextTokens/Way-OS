#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export TMPDIR=${WL_AGENTIC_TEST_SCRATCH:-$WL/local/tmp/way-agentic} PYTHONDONTWRITEBYTECODE=1
out=${WL_AGENTIC_TEST_OUT:-$WL/local/build/way-agentic}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
# The sanitizer variant's programs load the selected tool root's sanitizer runtimes (libasan8,
# libubsan1, the ones its compiler linked against), never the machine's: a folder holding only
# links to those two goes first on LD_LIBRARY_PATH for that variant alone, so that no other
# library of the root reaches the machine's own programs (python3) the test starts.
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 2
san_runtimes=$TMPDIR/san-runtimes
rm -rf "$san_runtimes"
mkdir -p "$san_runtimes"
for runtime in libasan.so.8 libubsan.so.1; do
    toolroot_inside "usr/lib/x86_64-linux-gnu/$runtime" "$runtime" 2>/dev/null && [ -f "$toolroot_real" ] || {
        echo "way-agentic: the selected tool root has no $runtime (sh tools/fetch-toolroot.sh)" >&2; exit 2; }
    ln -s "$toolroot_real" "$san_runtimes/$runtime"
done
saved_library_path=${LD_LIBRARY_PATH-}
for variant in plain san; do
    san=0; [ "$variant" != san ] || san=1
    export WL_AGENTIC_OUT=$out/$variant WL_AGENTIC_SCRATCH=$TMPDIR
    sh services/agentic/build.sh "$variant"
    make -s -C services OUT_ROOT="$out/gate" SAN="$san" EXTRA_CFLAGS=-Werror
    make -s -C tests/way-services OUT_ROOT="$out/gate" SAN="$san" EXTRA_CFLAGS=-Werror
    make -s -C services -f broker/Makefile OUT_ROOT="$out/ask" TEST_MOCK=1 SAN="$san" EXTRA_CFLAGS=-Werror
    if [ "$variant" = san ]; then
        LD_LIBRARY_PATH="$san_runtimes${saved_library_path:+:$saved_library_path}" python3 tests/way-agentic/host.py "$variant"
    else
        python3 tests/way-agentic/host.py "$variant"
    fi
done
