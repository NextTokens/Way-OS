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

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
HERE="$WL/tests/way-engine"
MODE="${1:-test}"
case "$MODE" in
test|measure) ;;
*) echo "run: mode must be test or measure" >&2; exit 2 ;;
esac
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
# The disassembler is the selected tool root's objdump (tools/toolroot-select.sh), by path
# with that root's library folder, each resolving physically inside the root, never the machine's (a clean Debian machine has no
# binutils); a root without it, or a disassembly that fails or lists no code, stops the run:
# only a whole disassembly is read for registers.
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 2
OBJDUMP=$(toolroot_program usr/bin/x86_64-linux-gnu-objdump objdump && echo .) || exit 2
OBJDUMP=${OBJDUMP%?}; OBJDUMP=${OBJDUMP%?}
OBJDUMP_LIBS=$(toolroot_library usr/lib/x86_64-linux-gnu "library folder" && echo .) || exit 2
OBJDUMP_LIBS=${OBJDUMP_LIBS%?}; OBJDUMP_LIBS=${OBJDUMP_LIBS%?}
mkdir -p "$WL/local/tmp/way-engine"
DISASSEMBLY=$(mktemp "$WL/local/tmp/way-engine/disassembly.XXXXXXXX")
if ! LD_LIBRARY_PATH=$OBJDUMP_LIBS "$OBJDUMP" -d --no-show-raw-insn \
        "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko" > "$DISASSEMBLY" ||
        ! grep -q '^Disassembly of section ' "$DISASSEMBLY"; then
    rm -f "$DISASSEMBLY"
    echo "run: way_engine.ko could not be disassembled ($OBJDUMP); its registers are not judged" >&2
    exit 2
fi
registers=0
grep -E -q '%([xyz]mm[0-9]+|st(\([0-7]\))?)([,) ]|$)' "$DISASSEMBLY" || registers=$?
rm -f "$DISASSEMBLY"
case "$registers" in
0) echo "run: way_engine.ko uses a floating-point or vector register" >&2
   exit 1 ;;
1) echo "run: way_engine.ko uses no floating-point or vector register" ;;
*) echo "run: the disassembly of way_engine.ko could not be read (grep status $registers)" >&2
   exit 2 ;;
esac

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
log_dir=$(dirname -- "$LOG" && echo .)
log_dir=${log_dir%?}; log_dir=${log_dir%?}
mkdir -p "$log_dir"
if [ "$MODE" = test ]; then
    # test.sh runs the functional checks three times (slice 4096, 0 and 1): each must print
    # engine_test's own "passed" line, then a kernel log with nothing from the engine.
    . "$WL/tools/instance/guest-lines.sh"
    INSTANCE_SUITE=way-engine INSTANCE_FAILED='WAY-ENGINE FAILED' GUEST_LINES_OUT=$LOG
    passed='WAY-ENGINE passed checks=[0-9]+'
    quiet='WAY-ENGINE kernel-log new_lines=[0-9]+ warnings_or_engine_lines=0'
    vm_boot "$NAME" "$NAME" "$passed
$quiet
$passed
$quiet
$passed
$quiet"
    printf 'way-engine: PASS test (%s)\n' "$vm_console"
    exit 0
fi
# measure: test.sh's run_measurements prints its settings, then one line before each harm pass,
# in a fixed order (every pass of slices 4096 and 0 under both policies, then the slice sweep);
# the timing lines between them vary in number and are read by summarize.py.
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-engine GUEST_LINES_OUT=$LOG INSTANCE_FAILED='WAY-ENGINE FAILED
WAY-HARM FAILED'
passes=$(cat "$PAYLOAD/passes") seconds=$(cat "$PAYLOAD/seconds")
want="WAY-MEASURE cpus=[0-9]+ passes=$passes seconds=$seconds preempt=.*"
pass=1
while [ "$pass" -le "$passes" ]; do
    for slice in 4096 0; do
        for policy in other fifo; do
            want="$want
WAY-HARM-PASS pass=$pass slice=$slice policy=$policy"
        done
    done
    pass=$((pass + 1))
done
for slice in 256 1024 4096 16384 65536 262144 1048576 0; do
    want="$want
WAY-HARM-PASS pass=sweep slice=$slice policy=other"
done
vm_boot "$NAME" "$NAME" "$want" > /dev/null
grep -E '^(WAY-|FAIL|run-vm|judge-boot:)' "$LOG" || true
python3 "$HERE/summarize.py" "$LOG"
printf 'way-engine: PASS measure (%s)\n' "$vm_console"
