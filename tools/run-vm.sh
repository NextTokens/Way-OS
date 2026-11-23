#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boot the development guest once and print its serial console.
#
# The guest is an ordinary user process (QEMU with KVM), bounded in memory, CPU
# and time. The forked kernel never runs on the host itself.
# Usage: sh tools/run-vm.sh [name]
#   WL_VM_MEMORY    guest memory in MiB (default 2048)
#   WL_VM_CPUS      guest CPUs (default 4)
#   WL_VM_SECONDS   time limit for the whole run (default 180)
#   WL_VM_APPEND    extra kernel command line (for example way.shell)
#   WL_VM_TPM=1     attach a software TPM (state under local/tmp)
#   WL_VM_RECORD    a file the caller names: the run's record of reasons is written there too,
#                   whole, before the verdict line (tools/run-vm-verdict.sh reads it)
#   WL_VM_CPU_QUOTA host CPU time the whole guest may use, in percent of one
#                   CPU (default 100 per guest CPU). A guest that keeps every
#                   CPU busy can reach the default, and the host then pauses
#                   it for milliseconds at a time; a timing test asks for
#                   headroom so that it does not measure those pauses.
# Exit status: 0 when QEMU ended with status 0 after the guest powered itself
# off, the console holds no failure marker, and the guest's init handed over
# its whole kernel log without a splat (tools/judge-boot.sh says how that is
# proven, tools/judge-log.sh what markers and splats are). The status is the
# verdict of record; its last line is the verdict line, and <run>/reasons says
# why a run failed. Four rules hold (the block after "set --" below): signals
# by number (A), one private session for the run (B), a record of reasons only
# this runner writes (C), one deadline for every wait (D).
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-system-x86_64 (and the rest of tools/toolroot-bin) by name
NAME="${1:-dev}"
. "$WL/tools/kernel-builder.sh"
OUT=${WL_KERNEL_OUT:-$(kernel_default_out "$NAME")} || exit 2
KERNEL="$OUT/arch/x86/boot/bzImage"
INITRD="$WL/local/build/initramfs-$NAME.cpio.gz"
MEMORY="${WL_VM_MEMORY:-2048}"
CPUS="${WL_VM_CPUS:-4}"
SECONDS_LIMIT="${WL_VM_SECONDS:-180}"
STAMP=$(date +%Y%m%d-%H%M%S)
RUN="$WL/local/tmp/vm-$NAME-$STAMP-$$"
LOG="$RUN/serial.log"

fail() { echo "run-vm: $*" >&2; exit 2; }
[ -f "$KERNEL" ] || fail "no kernel image at $KERNEL (run tools/build-kernel.sh)"
# kernel_tmpdir: a suite's TMPDIR that does not exist yet (a clean checkout's local/tmp/<suite>) is
# made before the shared check (tools/kernel-guest-verify.sh) makes its scratch in it, when the
# path, resolved physically from its nearest existing folder, lies inside the checkout's
# local/tmp; any other TMPDIR is left as it is (and the check fails as before).
kernel_tmpdir() {
    _kt_dir=${TMPDIR:-}
    case "$_kt_dir" in /*) ;; *) return 0 ;; esac
    case "/$_kt_dir/" in */../*|*/./*) return 0 ;; esac
    [ ! -e "$_kt_dir" ] && [ ! -L "$_kt_dir" ] || return 0
    _kt_wl=$(CDPATH= cd -P -- "${WL:?}" 2> /dev/null && pwd -P) || return 0
    _kt_base=$_kt_wl/local/tmp
    # The checkout's own local/tmp only: one that is a link, or resolves anywhere but there, is not.
    [ ! -L "$WL/local/tmp" ] || return 0
    if [ -d "$WL/local/tmp" ]; then _kt_base=$(CDPATH= cd -P -- "$WL/local/tmp" && pwd -P) || return 0; fi
    [ "$_kt_base" = "$_kt_wl/local/tmp" ] || return 0
    _kt_up=${_kt_dir%/} _kt_rest=
    while [ ! -e "$_kt_up" ] && [ ! -L "$_kt_up" ]; do
        _kt_rest=/${_kt_up##*/}$_kt_rest
        _kt_up=${_kt_up%/*}
        [ -n "$_kt_up" ] || return 0
    done
    _kt_real=$(CDPATH= cd -P -- "$_kt_up" 2> /dev/null && pwd -P)$_kt_rest || return 0
    case "$_kt_real" in "$_kt_base"/?*) mkdir -p -- "$_kt_real" 2> /dev/null || : ;; esac
}
kernel_tmpdir
# A guest build's output boots only when it passes the shared check (a host build's passes).
# Booted only as the boot check accepts it (tools/kernel-guest-verify.sh --boot); a kernel of the
# development mode is marked: the run is not evidence (its line below and the file not-evidence).
kernel_kind=$(sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT") ||
    fail "the kernel output $OUT is not booted: it does not pass tools/kernel-guest-verify.sh --boot"
[ -f "$INITRD" ] || fail "no initramfs at $INITRD (run tools/mk-initramfs.sh)"
[ -w /dev/kvm ] || fail "/dev/kvm is not usable by this user"

set -- qemu-system-x86_64 -name "waylinux-$NAME" -machine q35,accel=kvm -cpu host \
    -smp "$CPUS" -m "${MEMORY}M" -nodefaults -no-reboot \
    -kernel "$KERNEL" -initrd "$INITRD" \
    -append "console=ttyS0 panic=-1 log_buf_len=16M ${WL_VM_APPEND:-}" \
    -display none -monitor none -serial stdio \
    -device virtio-rng-pci

# What this runner keeps, from the moment its run's folder exists (the handler is set before the
# folder is made; a stop before it gives its reason and status 2):
#   the verdict of record is the exit status, 0 for PASS alone; the last line it writes is its
#   verdict line (PASS on standard output, FAIL on standard error), and before it the record
#   <run>/reasons is written whole, one fixed code a reason (rule C, tools/run-reasons.sh: the
#   console never reaches it, the judge hands its failing rules over by identifier);
#   A. every signal that would end it is caught by number, and the same set is held while it
#      cleans up and while it gives its verdict (tools/run-session.sh says which are not, why);
#   B. every process of the run (the TPM stand-in, QEMU and its launchers, the copy of its
#      console) runs in one session that the runner makes; the clean-up stops that session
#      whole, TERM, ten seconds, KILL, and the runner returns only when it is empty (a member
#      still running after KILL is a reason of its own); no other process is ever signalled;
#   D. one deadline: the run's processes get the guest's time limit, its launcher's ten
#      seconds after it and CLEANUP more; then the clean-up (CLEANUP and two seconds), the
#      judge, and CLEANUP seconds for its last lines. The copy fails an output that takes
#      nothing for CLEANUP seconds; the verdict line is tried once, and not waited for longer.
# Not promised: a line on an output that is closed or full (the status still says FAIL), and an
# end by KILL, STOP, 32, 33, or a fault of the shell itself.
RUN_TOOLS=$WL/tools
. "$RUN_TOOLS/run-session.sh"
. "$RUN_TOOLS/run-reasons.sh"
CLEANUP=10
DELIVERED="" DECIDED="" RUN_MADE=0 SESSION=""
START=$(date +%s)
DEADLINE=$((START + SECONDS_LIMIT + 10 + CLEANUP + 1))
LINES_BY=$((DEADLINE + CLEANUP + 2 + CLEANUP))
# alive <pid>: the process runs (one that ended and is not reaped yet does not).
alive() {
    read -r state 2> /dev/null < "/proc/$1/stat" || return 1
    state=${state##*) }
    case ${state%% *} in Z|X) return 1 ;; esac
}
# say <fd> <line> [file]: the file's lines and then the line, to that output, waiting for it
# no longer than the run's deadline for its lines allows (one second at the least).
say() {
    left=$((LINES_BY - $(date +%s)))
    [ "$left" -ge 1 ] || left=1
    python3 -I -B "$RUN_TOOLS/copy-stream.py" --say --to "$1" --within "$left" ${3:+--from "$3"} ${2:+"$2"}
}
# stop_run: the run's session stopped whole; a member still running after KILL is a reason.
stop_run() {
    [ -n "$SESSION" ] || return 0
    if ! left=$(run_session_stop "$SESSION" "$CLEANUP"); then
        reasons_add left-alive "$(printf '%s\n' "$left" | grep -c .) members of the run's session still ran after KILL"
    fi
    wait "$SESSION" 2> /dev/null || :
    SESSION=""
}
end_run() {
    code=$?
    set +e
    run_signals_hold
    # The folder's name is this process's own: when it is there, the run exists.
    if [ "$RUN_MADE" = 0 ] && [ ! -d "$RUN" ]; then
        [ "$code" -gt 128 ] || code=2
        echo "run-vm: stopped before the run's folder $RUN was made (status $code)" >&2
        exit "$code"
    fi
    stop_run
    # After a delivered line nothing here may write: its errors go nowhere.
    rm -f "$RUN/console" "$RUN/statuses" "$RUN/judge.reasons" 2> /dev/null
    # The verdict line is the one thing this handler checks: when none was DELIVERED (the run
    # stopped before its verdict, or the line could not be written), the run fails and its FAIL
    # line is given here, whatever else failed (the record, the file of lines).
    if [ -z "$DELIVERED" ]; then
        [ "$code" -ne 0 ] || code=1
        if [ -z "$DECIDED" ]; then
            if [ -n "$RUN_CAUGHT" ]; then
                reasons_add signal "$RUN_CAUGHT"
            else
                reasons_add stopped "$code"
            fi
            { echo "run-vm: the run stopped before its verdict (status $code)" >> "$RUN/lines"; } 2> /dev/null
        fi
        record_write 2> /dev/null
        say 2 "run-vm: FAIL, see $LOG" "$RUN/lines"
        rm -f "$RUN/lines" 2> /dev/null
    fi
    exit "$code"
}
# record_write: the record of reasons, whole, in the run's folder and, when the caller named one
# (WL_VM_RECORD), in that file: the record of THIS invocation, which a caller reads instead of
# finding a record through a line of the output (tools/run-vm-verdict.sh).
record_write() {
    reasons_write "$RUN/reasons" && { [ -z "${WL_VM_RECORD:-}" ] || reasons_write "$WL_VM_RECORD"; }
}
trap end_run EXIT
run_signals_trap
mkdir -p "${RUN%/*}"
mkdir "$RUN"
# A kernel of the development mode (tools/kernel-guest-verify.sh --boot said "development"): the run
# is marked, in its folder and on its output, as no evidence of anything, whatever its verdict.
if [ "$kernel_kind" = development ]; then
    echo "a kernel built on this machine, booted in the development mode (WL_KERNEL_BUILDER=host-development): $OUT" > "$RUN/not-evidence"
    echo "run-vm: NOT EVIDENCE: the kernel $OUT is a development build (WL_KERNEL_BUILDER=host-development); this run counts for nothing" >&2
fi
RUN_MADE=1
: > "$RUN/lines"

if [ "${WL_VM_TPM:-0}" = 1 ]; then
    mkdir -p "$RUN/tpm"
    set -- "$@" -chardev socket,id=chrtpm,path="$RUN/tpm/sock" \
        -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0
fi

if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope --quiet true 2>/dev/null; then
    set -- systemd-run --user --scope --quiet -p MemoryMax="$((MEMORY + 1024))M" \
        -p CPUQuota="${WL_VM_CPU_QUOTA:-$((CPUS * 100))}%" timeout --kill-after=10s "${SECONDS_LIMIT}s" "$@"
else
    set -- timeout --kill-after=10s "${SECONDS_LIMIT}s" "$@"
fi

# The run's processes, all in its session (rule B): the TPM stand-in, QEMU, and the copy of its
# console, which reaches the output and the log through a pipe of the run's own, byte for byte
# as it arrives, by tools/copy-stream.py (bounded memory; not by the host's tee, which does not
# always copy it whole). The onward copy ends with a line end, so that the verdict line begins a
# line of its own; the log is the console as it came. A copy that failed still reads to the end,
# so that QEMU's output is never refused. Their statuses come back in <run>/statuses.
RUN_PROCESSES='
run=$1 log=$2 copier=$3 stall=$4 tpm=$5
shift 5
if [ "$tpm" = 1 ]; then
    swtpm socket --tpm2 --tpmstate dir="$run/tpm" --ctrl type=unixio,path="$run/tpm/sock" --flags not-need-init &
    sleep 1
fi
"$@" < /dev/null > "$run/console" 2>&1 &
guest=$!
python3 -I -B "$copier" --end-line --stall "$stall" "$log" < "$run/console" &
copy=$!
status=0
wait "$guest" || status=$?
copied=0
wait "$copy" || copied=$?
printf "%s %s\n" "$status" "$copied" > "$run/statuses"
'
mkfifo "$RUN/console"
run_session_start sh -c "$RUN_PROCESSES" run-vm "$RUN" "$LOG" "$RUN_TOOLS/copy-stream.py" "$CLEANUP" "${WL_VM_TPM:-0}" "$@" &
SESSION=$!
while alive "$SESSION" && [ "$(date +%s)" -lt "$DEADLINE" ]; do sleep 0.2; done
! alive "$SESSION" || reasons_add deadline "the run's processes still ran $((DEADLINE - START)) s after its start"
stop_run
status="" copied=""
[ ! -f "$RUN/statuses" ] || read -r status copied < "$RUN/statuses" || :
rm -f "$RUN/console" "$RUN/statuses"
case $status in
"") reasons_add no-statuses "the run's processes ended without their statuses"
    echo "run-vm: the run's processes ended without their statuses" >> "$RUN/lines" ;;
0) ;;
124) reasons_add time-limit "$SECONDS_LIMIT s"
    echo "run-vm: QEMU ended with status 124: the guest's time limit ($SECONDS_LIMIT s)" >> "$RUN/lines" ;;
*) reasons_add emulator "$status"
    echo "run-vm: QEMU ended with status $status" >> "$RUN/lines" ;;
esac
case $copied in
""|0) ;;
*)  case $copied in 3) side=output ;; 4) side=log ;; 5) side=both ;; *) side=$copied ;; esac
    reasons_add copy "$side"
    echo "run-vm: the copy of the console ended with status $copied: $LOG is not the whole console" >> "$RUN/lines" ;;
esac

# The verdict. The guest's init keeps kernel messages off the console while a
# test runs, so a warning the test provoked is not among the lines the test
# printed, and what a test prints proves nothing about the kernel. The init
# hands the kernel log over itself, at the end, in a form a test can neither
# forge nor cut short (tools/guest/init), and the ring is made large enough
# (log_buf_len above) that no test fills it by accident; one that does fails,
# because the log then no longer begins at the boot. A run passes only when
# QEMU ended with status 0 (a time limit or a QEMU failure is not a pass,
# whatever was printed before) and tools/judge-boot.sh finds: no failure
# marker; the test's exit status 0 in the hand-over's end line (not in what
# the test printed: a test that kills the script around it never completed);
# the kernel log whole and without a splat, the console's tail up to the
# kernel's power-off line included.
# A kernel record of priority 0 to 4 fails the run too, unless the allow-list
# (tools/kernel-log.allow) names it for what this boot is: a small guest, of
# this name, on a kernel built from these configuration fragments.
scopes="--scope guest:small --scope vm:$(printf %s "$NAME" | tr -c 'A-Za-z0-9._+-' '_')"
if [ -f "$OUT/.way-fragments" ]; then
    while IFS= read -r fragment; do
        scopes="$scopes --scope config:$(basename "$fragment" .config | tr -c 'A-Za-z0-9._+\n-' '_')"
    done < "$OUT/.way-fragments"
fi
# shellcheck disable=SC2086  # the scopes are single words
judged=0
TMPDIR="$RUN" sh "$WL/tools/judge-boot.sh" --name "$NAME" $scopes --console "$LOG" --printed \
    --reasons "$RUN/judge.reasons" > /dev/null 2>> "$RUN/lines" || judged=$?
if [ -s "$RUN/judge.reasons" ]; then
    while read -r rule detail; do
        reasons_add "judge.$rule" "$detail" || reasons_add judge "a rule the judge named oddly"
    done < "$RUN/judge.reasons"
elif [ "$judged" -ne 0 ]; then
    reasons_add judge "status $judged"
fi
rm -f "$RUN/judge.reasons"
# Signals are held from here. Every step that can fail is done, or made explicitly harmless,
# BEFORE the one verdict line: the record written whole, the judge's and the runner's lines
# shown, the file of lines removed; after the line comes only `exit` (and the EXIT handler,
# which then changes neither the status nor the output). PASS is given only when there is no
# reason and its line was delivered; a line that could not be delivered leaves the run failed,
# and its FAIL is delivered here or, failing that, by the EXIT handler.
run_signals_hold
DECIDED=1
if [ -z "$RUN_REASONS" ] && record_write; then
    { [ ! -s "$RUN/lines" ] || say 2 "" "$RUN/lines"; } || :
    rm -f "$RUN/lines" 2> /dev/null || :
    if say 1 "run-vm: PASS ($LOG)"; then
        DELIVERED=pass
        exit 0
    fi
    reasons_add unwritten "the PASS line could not be written"
    { echo "run-vm: the PASS line could not be written, so the run counts as failed" >> "$RUN/lines"; } 2> /dev/null || :
fi
record_write || { echo "run-vm: the record of reasons could not be written" >> "$RUN/lines"; } 2> /dev/null || :
if say 2 "run-vm: FAIL, see $LOG" "$RUN/lines"; then
    DELIVERED=fail
fi
rm -f "$RUN/lines" 2> /dev/null || :
exit 1
