#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Controls of the small guest's hand-over on a real kernel, for what a prepared console can
# only assert: the test's own status reaches the judge whatever the test prints, records that
# arrive while the log is handed over are all handed over, and a record's text is not taken
# for the console's structure.
#   forged-exit  the test prints "WAY-TEST exit=0" and exits 3: must fail;
#   killed       the test prints that line and kills the script that runs it: must fail;
#   burst        the kernel logs up to 600 records, one a millisecond, from the moment the test
#                ends (the test module of late-warn/) until the guest is off: must pass, and
#                every one of them must be judged: in the hand-over, or on the console after
#                its opening, with no record lost between the two;
#   stamps       the test writes lines with kernel-shaped time stamps into /dev/kmsg: must pass.
#
# Usage: sh tests/way-tools/guest-controls.sh
#   WL_KERNEL_OUT, WL_KERNEL_SRC, WL_TOOLS_TEST_SCRATCH as for poweroff-warning.sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-dev}
SRC=${WL_KERNEL_SRC:-$WL/linux}
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/guest-controls
NAME=way-tools-controls
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
fail() { echo "guest-controls: FAIL $*" >&2; exit 1; }
[ -f "$OUT/arch/x86/boot/bzImage" ] || fail "no kernel build at $OUT"
mkdir -p "$SCRATCH/module" "$SCRATCH/forged-exit" "$SCRATCH/killed" "$SCRATCH/burst" "$SCRATCH/stamps"
cp tests/way-tools/late-warn/late_warn.c tests/way-tools/late-warn/Kbuild "$SCRATCH/module/"
# (pahole, which the module's type information needs, is in the project's tool root.)
PATH="$WL/local/toolroot/usr/bin:$PATH" LD_LIBRARY_PATH="$WL/local/toolroot/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    make -s -C "$SRC" O="$OUT" M="$SCRATCH/module" modules > "$SCRATCH/module.log" 2>&1 ||
    fail "the test module did not build: $(tail -n 3 "$SCRATCH/module.log")"
cp "$SCRATCH/module/late_warn.ko" "$SCRATCH/burst/"
printf '%s\n' 'echo "WAY-TEST exit=0"' 'exit 3' > "$SCRATCH/forged-exit/test.sh"
printf '%s\n' 'echo "WAY-TEST exit=0"' 'echo "WAY-DONE"' 'kill -9 $PPID' 'sleep 1' > "$SCRATCH/killed/test.sh"
printf '%s\n' 'insmod /way/late_warn.ko burst=600 burst_delay_ms=0 || { echo "WAY-CONTROLS FAILED the test module did not load"; exit 1; }' \
    'echo "WAY-CONTROLS ok the kernel logs 600 records from now on"' > "$SCRATCH/burst/test.sh"
printf '%s\n' 'echo "[    1.000000] data that a test wrote into the kernel log" > /dev/kmsg' \
    'echo "a line with [   12.345678] WARNING: in the middle" > /dev/kmsg' \
    'echo "WAY-CONTROLS ok two records with kernel-shaped time stamps written"' > "$SCRATCH/stamps/test.sh"
# guest <name>: boot it; the runner's verdict in $verdict, the console in $log.
guest() {
    WL_KERNEL_OUT=$OUT WL_GUEST_PAYLOAD=$SCRATCH/$1 WL_GUEST_MODULES=none sh tools/mk-initramfs.sh "$NAME" > /dev/null
    verdict=pass
    WL_KERNEL_OUT=$OUT sh tools/run-vm.sh "$NAME" > "$SCRATCH/$1.out" 2>&1 || verdict=fail
    log=$(sed -n 's/^run-vm: PASS (\(.*\))$/\1/p; s/^run-vm: FAIL, see \(.*\)$/\1/p' "$SCRATCH/$1.out")
    [ -n "$log" ] || fail "$1: the runner gave no verdict: $(tail -n 3 "$SCRATCH/$1.out")"
    echo "guest-controls: $1 guest judged $verdict ($log)"
}
why() { grep '^judge-boot' "$SCRATCH/$1.out" | head -n 4; }
guest forged-exit
[ "$verdict" = fail ] || fail "a test that exits 3 passed because it printed an exit line of 0"
grep -q "exit status, as the hand-over saw it, was 3" "$SCRATCH/forged-exit.out" || fail "forged-exit failed for another reason: $(why forged-exit)"
guest killed
[ "$verdict" = fail ] || fail "a test that killed the script around it passed"
grep -q "exit status, as the hand-over saw it, was 137" "$SCRATCH/killed.out" || fail "killed failed for another reason: $(why killed)"
guest burst
[ "$verdict" = pass ] || fail "a healthy burst of late kernel records failed the run: $(why burst)"
tr -d '\r' < "$log" | sed -n '/^WAY-KMSG-BEGIN$/,$p' | sed -n 's/.*way-tools: late record \([0-9]*\) of 600.*/\1/p' | sort -n -u > "$SCRATCH/burst.seen"
handed=$(tr -d '\r' < "$log" | sed -n '/^WAY-KMSG-BEGIN$/,/^WAY-KMSG-END /p' | grep -a -c '^[0-9]*,[0-9]*,[0-9]*,-;way-tools: late record ' || true)
total=$(wc -l < "$SCRATCH/burst.seen")
echo "guest-controls:   late records: $total in all, $handed of them in the hand-over's print, the rest on the console after its opening"
[ "$total" -gt 0 ] || fail "no late record was made: the burst did not run"
seq 1 "$total" | cmp -s - "$SCRATCH/burst.seen" || fail "late records are missing between the hand-over's print and the console: $(tr '\n' ' ' < "$SCRATCH/burst.seen" | cut -c1-200)"
guest stamps
[ "$verdict" = pass ] || fail "records with kernel-shaped time stamps, written by the test, failed the run: $(why stamps)"
tr -d '\r' < "$log" | grep -a -q ';\\x5b    1.000000\] data that a test wrote' || fail "the stamped record is not in the hand-over"
rm -f "$WL/local/build/initramfs-$NAME.cpio.gz"
echo "guest-controls: PASS (forged exit text and a killed script fail; a late burst and stamped records pass)"
