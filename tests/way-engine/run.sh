#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the small-model engine's guest tests: build the payload, pack a guest
# with the engine's modules, boot it and judge the serial log.
#
# Usage: sh tests/way-engine/run.sh [test|measure]
#   test      functional tests: golden vectors, malformed models, misuse,
#             concurrency (about a minute)
#   measure   time per inference and the harm measurement; prints the tables
#             of docs/interfaces/way-engine.md at the end (about ten minutes)
#   WL_KERNEL_SRC   kernel tree with the engine
#   WL_KERNEL_OUT   its build directory (default: the engine variant, built by
#                   tools/kernel-variant.sh when absent)
#   WL_VM_CPUS, WL_VM_MEMORY, WL_VM_APPEND   as for tools/run-vm.sh
# The guest is an ordinary user process; nothing touches the host's kernel.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$WL/tests/way-engine"
MODE="${1:-test}"
NAME="way-engine-$MODE"
. "$WL/tools/kernel-out.sh"
kernel_out engine
export WL_KERNEL_OUT

[ -f "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko" ] || {
    echo "run: no engine module in $WL_KERNEL_OUT (build the kernel with kernel/configs/way-engine.config)" >&2
    exit 2
}

# Integer only, down to the instructions: the module must not touch a
# floating-point or vector register. The kernel's compiler flags already
# forbid it; this makes a change of flags or of toolchain show up here.
if objdump -d --no-show-raw-insn "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko" |
    grep -E -q '%([xyz]mm[0-9]+|st(\([0-7]\))?)([,) ]|$)'; then
    echo "run: way_engine.ko uses a floating-point or vector register" >&2
    exit 1
fi
echo "run: way_engine.ko uses no floating-point or vector register"

PAYLOAD=$(sh "$HERE/build.sh" "$MODE")
WL_GUEST_MODULES="drivers/way/engine/*.ko" WL_GUEST_PAYLOAD="$PAYLOAD" \
    sh "$WL/tools/mk-initramfs.sh" "$NAME"

case "$MODE" in
measure)
    WL_VM_SECONDS="${WL_VM_SECONDS:-2700}"
    # The measurement keeps every guest CPU busy. Without headroom the
    # guest's own CPU limit on the host pauses it for milliseconds at a time,
    # and the pauses would be read as lateness.
    WL_VM_CPU_QUOTA="${WL_VM_CPU_QUOTA:-$(((${WL_VM_CPUS:-4} + 2) * 100))}"
    export WL_VM_CPU_QUOTA
    ;;
*) WL_VM_SECONDS="${WL_VM_SECONDS:-600}" ;;
esac
export WL_VM_SECONDS

LOG="$WL/local/tmp/way-engine/$MODE-latest.log"
mkdir -p "$(dirname "$LOG")"
if [ "$MODE" = test ]; then
    # test.sh runs the functional checks three times (slice 4096, 0 and 1): each must print
    # engine_test's own "passed" line and a kernel log with nothing from the engine.
    . "$WL/tools/instance/guest-lines.sh"
    INSTANCE_SUITE=way-engine INSTANCE_FAILED='WAY-ENGINE FAILED' GUEST_LINES_OUT=$LOG
    passed='WAY-ENGINE passed checks=[0-9]+'
    quiet='WAY-ENGINE kernel-log new_lines=[0-9]+ warnings_or_engine_lines=0'
    vm_boot "$NAME" "$NAME" "$passed
$passed
$passed
$quiet
$quiet
$quiet"
    printf 'way-engine: PASS test (%s)\n' "$vm_console"
    exit 0
fi
status=0
sh "$WL/tools/run-vm.sh" "$NAME" > "$LOG" 2>&1 || status=$?
grep -E '^(WAY-|FAIL|run-vm|judge-boot:)' "$LOG" || true
tail -n 1 "$LOG"
if [ "$MODE" = measure ] && [ "$status" -eq 0 ]; then
    python3 "$HERE/summarize.py" "$LOG"
fi
exit "$status"
