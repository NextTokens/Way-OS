#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Controls of the small guest's hand-over on a real kernel, for what a prepared console can
# only assert: the test's own status reaches the judge whatever the test prints, records that
# arrive while the log is handed over are all handed over, and a record's text is not taken
# for the console's structure.
#   forged-exit  the test prints "WAY-TEST exit=0" and exits 3: must fail;
#   killed       the test prints that line and kills the script that runs it: must fail;
#   burst        the kernel logs up to 600 harmless records (priority 6), one a millisecond,
#                from the moment the test ends (the test module of late-warn/): must pass, and
#                every record the log held at the hand-over's last read is in its print,
#                numbered without a gap (what is logged after that is not seen: the console
#                then takes priority 0 to 4 alone);
#   warn-burst   the same burst at priority 4: must fail, and none of it may be lost: each
#                record is in the print or on the console after it, numbered without a gap;
#   warn-line    the kernel logs one line of priority 4 that is no splat: must fail; the
#                judge, asked again about that console under lists made here, passes it
#                only under an entry for this guest that has a reason, and so does the
#                runner;
#   poweroff-line  such a line in the kernel's power-off work, after the hand-over's last
#                read: must fail;
#   stamps       the test writes lines with kernel-shaped time stamps into /dev/kmsg: must pass.
#
# Usage: sh tests/way-tools/guest-controls.sh
#   WL_KERNEL_OUT, WL_KERNEL_SRC, WL_TOOLS_TEST_SCRATCH as for poweroff-warning.sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
SRC=${WL_KERNEL_SRC:-$WL/linux}
# The dev variant's kernel, built when it is absent (a small guest: no lane is held here).
OUT=${WL_KERNEL_OUT:-$(WL_KERNEL_SRC=$SRC sh tools/kernel-variant.sh dev)}
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/guest-controls
NAME=way-tools-controls
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# How the runner is read: its status, its last line, its record of reasons (tools/run-reasons.sh,
# tools/run-vm-verdict.sh); never the text of its output for why a run failed.
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
# failed_for <guest> <code> <what its detail holds> <code...>: the guest's run failed for exactly
# those codes, and the first reason of <code> in its record holds that text.
failed_for() {
    guest_name=$1 guest_code=$2 guest_text=$3
    shift 3
    run_vm_failed_for "$SCRATCH/$guest_name.out" "$status" "$@" || fail "$guest_name: not for exactly $*: $run_vm_why"
    run_vm_reason "$SCRATCH/$guest_name.out" "$status" "$guest_code" | grep -q -F -e "$guest_text" ||
        fail "$guest_name: its record's $guest_code does not say '$guest_text': $(run_vm_reason "$SCRATCH/$guest_name.out" "$status" "$guest_code")"
}
fail() { echo "guest-controls: FAIL $*" >&2; exit 1; }
[ -f "$OUT/arch/x86/boot/bzImage" ] || fail "no kernel build at $OUT (WL_KERNEL_OUT names one; without it tools/kernel-variant.sh dev builds it)"
# The output this suite reads and boots, held to the boot check before any use
# (tools/kernel-guest-verify.sh --boot): a build on this machine is refused in every mode.
sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || { echo "guest-controls: the kernel $OUT is refused by tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2; exit 2; }
mkdir -p "$SCRATCH/module" "$SCRATCH/forged-exit" "$SCRATCH/killed" "$SCRATCH/burst" "$SCRATCH/stamps" \
    "$SCRATCH/warn-line" "$SCRATCH/poweroff-line" "$SCRATCH/warn-burst"
# The test module of late-warn/ is built with the dev kernel, in the same run (kernel/variants.conf
# names its folder; tools/build-kernel.sh builds it into the output's extmod/): nothing is
# compiled against the output here.
[ -f "$OUT/extmod/tests/way-tools/late-warn/late_warn.ko" ] ||
    fail "no test module in $OUT/extmod/tests/way-tools/late-warn (the dev variant builds it with its kernel)"
cp "$OUT/extmod/tests/way-tools/late-warn/late_warn.ko" "$SCRATCH/module/"
for payload in burst warn-line poweroff-line warn-burst; do cp "$SCRATCH/module/late_warn.ko" "$SCRATCH/$payload/"; done
LOADS='|| { echo "WAY-CONTROLS FAILED the test module did not load"; exit 1; }'
printf '%s\n' "insmod /way/late_warn.ko line=1 $LOADS" 'echo "WAY-CONTROLS ok the kernel has logged a line of priority 4"' > "$SCRATCH/warn-line/test.sh"
printf '%s\n' "insmod /way/late_warn.ko poweroff_line=1 $LOADS" 'echo "WAY-CONTROLS ok the kernel will log a line of priority 4 as it powers off"' > "$SCRATCH/poweroff-line/test.sh"
printf '%s\n' "insmod /way/late_warn.ko burst=600 burst_delay_ms=0 burst_level=4 $LOADS" 'echo "WAY-CONTROLS ok the kernel logs 600 records of priority 4 from now on"' > "$SCRATCH/warn-burst/test.sh"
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
    # This guest's record of reasons, named here and removed before its run.
    WL_VM_RECORD=$SCRATCH/$1.record
    export WL_VM_RECORD
    rm -f "$WL_VM_RECORD"
    status=0
    WL_KERNEL_OUT=$OUT sh tools/run-vm.sh "$NAME" > "$SCRATCH/$1.out" 2>&1 || status=$?
    verdict=pass
    [ "$status" -eq 0 ] || verdict=fail
    # The verdict is the status; the log is the one the runner's own last line names.
    log=$(run_vm_log "$SCRATCH/$1.out" "$status") || fail "$1: the runner's last line is not its verdict: $(tail -n 3 "$SCRATCH/$1.out")"
    echo "guest-controls: $1 guest judged $verdict ($log)"
}
why() { grep '^judge-boot' "$SCRATCH/$1.out" | head -n 4; }
guest forged-exit
[ "$verdict" = fail ] || fail "a test that exits 3 passed because it printed an exit line of 0"
failed_for forged-exit judge.test-status "exit status, as the hand-over saw it, was 3" judge.log.marker judge.test-status
guest killed
[ "$verdict" = fail ] || fail "a test that killed the script around it passed"
failed_for killed judge.test-status "exit status, as the hand-over saw it, was 137" judge.test-status
guest burst
[ "$verdict" = pass ] || fail "a healthy burst of late kernel records failed the run: $(why burst)"
# seen <payload>: which late records the console holds from the hand-over's beginning on
# (in $SCRATCH/<payload>.seen), how many in all ($total), how many of them as records of
# the print ($handed); the others are kernel lines of the console after its opening.
seen() {
    tr -d '\r' < "$log" | sed -n '/^WAY-KMSG-BEGIN$/,$p' | sed -n 's/.*way-tools: late record \([0-9]*\) of 600.*/\1/p' | sort -n -u > "$SCRATCH/$1.seen"
    handed=$(tr -d '\r' < "$log" | sed -n '/^WAY-KMSG-BEGIN$/,/^WAY-KMSG-END /p' | grep -a -c '^[0-9]*,[0-9]*,[0-9]*,-;way-tools: late record ' || true)
    total=$(wc -l < "$SCRATCH/$1.seen")
    [ "$total" -gt 0 ] || fail "$1: no late record was made: the burst did not run"
    seq 1 "$total" | cmp -s - "$SCRATCH/$1.seen" || fail "$1: late records are missing between the hand-over's print and the console: $(tr '\n' ' ' < "$SCRATCH/$1.seen" | cut -c1-200)"
}
# Harmless records (priority 6): those the log held at the last read are printed, each once;
# what the kernel logs after that is not seen (the console takes priority 0 to 4 alone).
seen burst
echo "guest-controls:   late records of priority 6: $total printed by the hand-over, none lost before its last read"
[ "$handed" = "$total" ] || fail "burst: $((total - handed)) records of priority 6 stand on the console after its opening, which takes priority 0 to 4 alone"
# The same burst at priority 4 fails the run, and none of it is lost: a record is in the
# print, with its priority, or on the console after the print, where every line is a warning.
guest warn-burst
[ "$verdict" = fail ] || fail "a burst of kernel records of priority 4 passed"
failed_for warn-burst judge.log.warning "way-tools: late record " judge.log.warning
seen warn-burst
echo "guest-controls:   late records of priority 4: $total in all, $handed in the hand-over's print, $((total - handed)) on the console after it, none missing between"
# A kernel line of priority 4 that is no splat fails the run; an entry of the allow-list
# passes it only in its scope, and only with a reason. (One guest; the judge is asked again
# about its console under lists made here.)
guest warn-line
[ "$verdict" = fail ] || fail "a kernel record of priority 4 that is no splat passed"
failed_for warn-line judge.log.warning "way-tools: a line of priority 4 that is no splat" judge.log.warning
rejudge() { # <list> <pass|fail> <what>
    got=pass
    sh tools/judge-boot.sh --name warn-line --scope guest:small --scope "vm:$NAME" --console "$log" --printed --allow "$1" > "$SCRATCH/rejudge.out" 2>&1 || got=fail
    [ "$got" = "$2" ] || fail "$3: judged $got, expected $2: $(grep judge-boot "$SCRATCH/rejudge.out" | head -n 4)"
    echo "guest-controls:   the warn-line guest's console, $3: judged $got"
}
entry() { # <scope> <reason line>
    { cat tools/kernel-log.allow; printf '\nentry: test-line\nscope: %s\npriority: 4\npattern: way-tools: a line of priority 4 that is no splat\n%s\n' "$1" "$2"; } > "$SCRATCH/test.allow"
}
WHY='reason: The control of tests/way-tools makes the kernel log this line on purpose.'
entry "vm:$NAME" "$WHY"
rejudge "$SCRATCH/test.allow" pass "under an entry for this guest"
entry "vm:way-another-guest" "$WHY"
rejudge "$SCRATCH/test.allow" fail "under an entry for another guest"
entry "guest:instance" "$WHY"
rejudge "$SCRATCH/test.allow" fail "under an entry for instances"
entry "vm:$NAME" ""
rejudge "$SCRATCH/test.allow" fail "under an entry without a reason"
grep -q 'entry test-line has no reason: refused' "$SCRATCH/rejudge.out" || fail "the entry without a reason was not refused by name: $(cat "$SCRATCH/rejudge.out" | head -n 4)"
# And through the runner itself, under a list of the control's making.
entry "vm:$NAME" "$WHY"
export WL_KERNEL_LOG_ALLOW=$SCRATCH/test.allow
guest warn-line
unset WL_KERNEL_LOG_ALLOW
[ "$verdict" = pass ] || fail "the warn-line guest failed under an entry for it: $(why warn-line)"
# The same line in the kernel's power-off work, after the hand-over's last read: on the
# console, which then takes priority 0 to 4 alone, and so a warning.
guest poweroff-line
[ "$verdict" = fail ] || fail "a kernel line of priority 4 in the power-off's work passed"
failed_for poweroff-line judge.log.warning "way-tools: a line of priority 4 in the kernel's power-off work" judge.log.warning
guest stamps
[ "$verdict" = pass ] || fail "records with kernel-shaped time stamps, written by the test, failed the run: $(why stamps)"
tr -d '\r' < "$log" | grep -a -q ';\\x5b    1.000000\] data that a test wrote' || fail "the stamped record is not in the hand-over"
rm -f "$WL/local/build/initramfs-$NAME.cpio.gz"
echo "guest-controls: PASS (forged exit text and a killed script fail; a harmless late burst and stamped records pass; a kernel line of priority 4 fails, during the test, in a burst and in the power-off, and passes only under an entry of the allow-list that is for this guest and has a reason)"
