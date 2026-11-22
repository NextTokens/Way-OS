#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR="$WL/local/tmp/way-sched"
mkdir -p "$TMPDIR"
. "$WL/env.sh"
PAYLOAD="$TMPDIR/payload"
OUT=${WL_BPF_OUT:-$WL/local/build/bpf-way-sched}
WL_BPF_TEST=1 sh "$WL/tools/build-bpf.sh" >&2
mkdir -p "$PAYLOAD"
# Under the default tool root the loaders are static and copied as they are. Under any other
# they are dynamic (tools/build-bpf.sh): copied with their libraries and loader from the
# tool root's guest runtime into lib/ (a .way-closure list), and test.sh starts them through
# that loader; the Rust workload is built by tools/toolroot-bin's rustc.
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
if [ "$WL_TOOLROOT_DEFAULT" = 1 ]; then
    cp "$OUT/build/bin/scx_simple" "$OUT/build/bin/scx_way" "$OUT/build/test-bin/scx_broken" "$PAYLOAD/"
else
    PATH="$WL/tools/toolroot-bin:$PATH"
    export PATH
    sh "$WL/tools/toolroot-closure.sh" "$OUT/build/bin/scx_simple" "$OUT/build/bin/scx_way" \
        "$OUT/build/test-bin/scx_broken" --into "$PAYLOAD" --lib "$PAYLOAD/lib" >&2
fi
rustc --edition=2021 -O -D warnings -C target-feature=+crt-static \
    --remap-path-prefix "$WL"=. "$WL/tests/way-sched/workload.rs" -o "$PAYLOAD/workload"
cp "$WL/tests/way-sched/test.sh" "$PAYLOAD/"
printf '%s\n' "${WL_SCHED_PASSES:-5}" > "$PAYLOAD/passes"
printf '%s\n' "${WL_SCHED_SECONDS:-4}" > "$PAYLOAD/seconds"
printf '%s\n' "${WL_SCHED_MODE:-test}" > "$PAYLOAD/mode"
chmod 755 "$PAYLOAD/test.sh"
echo "$PAYLOAD"
