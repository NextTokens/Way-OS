#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the judge in tools/run-vm.sh: which serial logs pass and which fail.
#
# No guest and no kernel: a stand-in named qemu-system-x86_64, first on PATH for this script
# only, prints a prepared serial log, and run-vm.sh judges it as it judges a guest's. The cases
# are the shapes the red-team batteries produce, the false pass among them: a child process
# prints WAY-RT-FAILED, nobody collects its status, and the test script exits 0.
#
# Usage: sh tests/way-redteam/judge-test.sh
#   WL_RT_JUDGE_SCRATCH  scratch folder (default local/tmp/way-redteam-judge)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
SCRATCH=${WL_RT_JUDGE_SCRATCH:-$WL/local/tmp/way-redteam-judge}
NAME=way-redteam-judge
INITRD=$WL/local/build/initramfs-$NAME.cpio.gz

fail() { echo "judge-test: FAIL $*" >&2; exit 1; }
# How run-vm.sh is read: its status, its own last line and its record of reasons
# (tools/run-reasons.sh, tools/run-vm-verdict.sh).
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
# Each run's record of reasons, named here and removed before the run.
WL_VM_RECORD=$SCRATCH/record
export WL_VM_RECORD
JT_PATH=""
[ -w /dev/kvm ] || fail "run-vm.sh refuses to start without /dev/kvm, also for a stand-in"

mkdir -p "$SCRATCH/bin" "$SCRATCH/kernel/arch/x86/boot" "$WL/local/build"
: > "$SCRATCH/kernel/arch/x86/boot/bzImage"
# The stand-in kernel, shaped as a guest build booted from the pinned image's own kernel, so the
# runners take it (tools/kernel-guest-verify.sh --boot) and this test judges only the judges.
WL="$WL" sh "$WL/tests/way-tools/standin-kernel.sh" "$SCRATCH/kernel"
made_initrd=0
[ -e "$INITRD" ] || { : > "$INITRD"; made_initrd=1; }
cat > "$SCRATCH/bin/qemu-system-x86_64" <<'STANDIN'
#!/bin/sh
# Stand-in for the judge test: prints the prepared serial log, starts nothing.
cat "$WL_RT_JUDGE_SERIAL"
STANDIN
chmod 755 "$SCRATCH/bin/qemu-system-x86_64"
cleanup() { [ "$made_initrd" = 0 ] || rm -f "$INITRD"; }
trap cleanup EXIT

cases=0
# judge <pass|fail> <name>: the serial log is read from standard input, one line per line; the
# carriage returns of a real serial console are added here, and with them what the guest's
# first process (tools/guest/handover.c) prints around a test and the runner requires: its
# commitment at the top and, around WAY-DONE, its hand-over of the kernel log, whose end line
# carries the test's exit status, and the power-off.
# tests/way-tools/run.sh has the cases about that hand-over and about kernel splats.
SECRET=5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de
COMMIT=$(printf %s "$SECRET" | sha256sum | cut -c1-64)
# judge <pass|fail> <name> [code...]: the prepared log through run-vm.sh; a negative case names
# the codes of its record of reasons (tools/run-reasons.sh), all of them.
judge() {
    want=$1 name=$2
    shift 2
    serial=$SCRATCH/$name.serial
    awk -v secret="$SECRET" -v commit="$COMMIT" -v status=0 '
        NR == 1 { print "[    0.000000] Linux version 7.3.4"; print "WAY-INIT commit=" commit }
        /^WAY-TEST exit=/ { status = substr($0, 15) }
        $0 == "WAY-DONE" {
            print "WAY-KMSG-BEGIN"; print "5,0,0,-;Linux version 7.3.4"
            print; print "WAY-KMSG-END " secret " last=0 status=" status " tail=console"
            print "[    9.000001] WAY-HANDOVER console open " substr(commit, 1, 16)
            print "[    9.000002] reboot: Power down"; next
        }
        { print }' | sed 's/$/\r/' > "$serial"
    out=$SCRATCH/$name.out
    rm -f "$WL_VM_RECORD"
    status=0
    PATH=${JT_PATH:+$JT_PATH:}$SCRATCH/bin:$PATH WL_RT_JUDGE_SERIAL=$serial WL_KERNEL_OUT=$SCRATCH/kernel \
        WL_VM_SECONDS=20 sh "$WL/tools/run-vm.sh" "$NAME" > "$out" 2>&1 || status=$?
    got=pass
    [ "$status" -eq 0 ] || got=fail
    # The verdict is the status; the log is the one run-vm.sh's own last line names, and the run
    # folder holds it and its record, nothing else. A run expected to fail fails for exactly the
    # reasons named in its record, and no other (no failed console copy beside them).
    log=$(run_vm_log "$out" "$status") || fail "$name: run-vm.sh's last line is not its verdict: $(tail -n 3 "$out")"
    if [ "$want" = fail ] && [ "$got" = fail ] && ! run_vm_failed_for "$out" "$status" "$@"; then
        got="fail, $run_vm_why"
    fi
    cmp -s "$log" "$serial" || got="$got, on a log that is not the prepared one"
    jt_codes=$(reasons_codes "$WL_VM_RECORD" | tr '\n' ' ') || jt_codes="(unreadable)"
    rm -f "$log" "${log%/*}/reasons"
    rmdir "${log%/*}"
    [ -n "${JT_PATH:-}" ] && return 0
    [ "$got" = "$want" ] || fail "$name: judged $got, expected $want"
    cases=$((cases + 1))
    echo "judge-test: ok $name ($got)"
}

judge pass clean <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT ok [engine] engine attack group done
WAY-TEST exit=0
WAY-DONE
LOG

# The false pass: the child's line is in the log, the script's status is clean.
judge fail rt-child-failed-status-clean judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT-FAILED [engine/run-edges] (rt_engine.c:185): run_rows(in, 1, out, 0, &r): Invalid argument
WAY-RT ok [engine] engine attack group done
WAY-RT done all failed=0
WAY-TEST exit=0
WAY-DONE
LOG

judge fail rt2-child-failed-status-clean judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT2-FAILED rt2_pool.c:300 victim issue: Input/output error
WAY-RT2 done all failed=0
WAY-TEST exit=0
WAY-DONE
LOG

judge fail suite-failed-with-a-space judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-CONSENT FAILED approve
WAY-TEST exit=0
WAY-DONE
LOG

judge fail first-battery-failed judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-REDTEAM FAILED consent_limits_fixture setup exit 90
WAY-TEST exit=0
WAY-DONE
LOG

judge fail test-exit-status judge.log.marker judge.test-status <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-TEST exit=1
WAY-DONE
LOG

judge fail guest-did-not-finish judge.no-handover <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT ok [lsm] started
LOG

# A guest that panicked never reaches the init's hand-over of the kernel log.
judge fail kernel-panic judge.no-handover <<'LOG'
WAY-BOOT kernel=7.3.4
[    3.141593] Kernel panic - not syncing: Attempted to kill init!
LOG

# The marker alone on its line, as a suite that says nothing more prints it.
judge fail failed-alone-on-its-line judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-CONSENT FAILED
WAY-TEST exit=0
WAY-DONE
LOG

judge fail rt-failed-alone-on-its-line judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT2-FAILED
WAY-TEST exit=0
WAY-DONE
LOG

# Every form the suites print after the space form, as the judge took them before the hyphen
# form was added: a colon (tests/way-hook/test.sh), a quote, text run on.
judge fail failed-with-a-colon judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-HOOK FAILED: no oom kill was scored
WAY-TEST exit=0
WAY-DONE
LOG

judge fail failed-with-a-quote judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-AUDITQUOTE FAILED'
WAY-TEST exit=0
WAY-DONE
LOG

judge fail failed-with-text-run-on judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT FAILEDOVER to the second path
WAY-TEST exit=0
WAY-DONE
LOG

judge fail rt-failed-with-a-colon judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT-FAILED: a child
WAY-TEST exit=0
WAY-DONE
LOG

judge fail rt2-failed-with-a-comma judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT2-FAILED, said the group
WAY-TEST exit=0
WAY-DONE
LOG

# The hyphen form is a whole word: a longer word that begins with it is not the marker.
judge pass a-longer-word <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT-FAILEDNESS is not a verdict
WAY-RT2-FAILED_COUNT 0
WAY-TEST exit=0
WAY-DONE
LOG

# Findings and words inside messages are not failure markers: a confirmed weakness is the
# product of a red-team run, and only a line that starts with the marker counts.
judge pass findings-and-words <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT-OPEN RT-EN-1 [engine/hostile-files]: mutation at 9 bit 0 gave Device or resource busy
WAY-RT2-OPEN RT2-AU-2 an innocent user's consent issue was refused EAGAIN 9 of 30 times
WAY-REDTEAM FINDING S3:consent_rate_limit no EAGAIN inside the minute
WAY-RT-NOTRUN [engine/interrupt] the hostile-model groups need an unsealed engine
WAY-RT ok [audit] a record named WAY-RT-FAILED in its payload
WAY-RT-KERNEL-BEGIN
[    1.000000] way: WAY-RT-FAILED is not a kernel message
WAY-RT-KERNEL-END
WAY-TEST exit=0
WAY-DONE
LOG

# A negative case whose console copy failed, early or late (all of the log copied, then a
# failure): the run fails, but not for the case's reason alone, and it does not count as one.
run_vm_failing_copies "$SCRATCH/copies"
for copy in early late; do
    JT_PATH=$SCRATCH/copies/$copy
    judge fail "rt-child-failed-status-clean-$copy-copy" judge.log.marker <<'LOG'
WAY-BOOT kernel=7.3.4
WAY-RT-FAILED [engine/run-edges] (rt_engine.c:185): run_rows(in, 1, out, 0, &r): Invalid argument
WAY-TEST exit=0
WAY-DONE
LOG
    JT_PATH=""
    [ "$got" != fail ] || fail "a console copy that failed $copy was taken for the case's own failure"
    case " $jt_codes" in *" copy "*) ;; *) fail "a console copy that failed $copy is not in the run's record: $jt_codes" ;; esac
    cases=$((cases + 1))
    echo "judge-test: ok a negative case whose console copy failed $copy is not its expected failure ($got)"
done

echo "judge-test: PASS ($cases cases)"
