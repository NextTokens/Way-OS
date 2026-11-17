#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of how a boot is judged: which runs pass and which fail.
#
# No guest and no kernel. A stand-in named qemu-system-x86_64, first on PATH for this script
# only, plays a prepared run: for tools/run-vm.sh it prints a serial console; for
# tools/instance/run-instance.sh it writes the console where QEMU would and saves the kernel
# log on the results disk as the payload disk's run.sh does, with the token it finds there.
# The runners then judge that run exactly as they judge a guest's.
#
#  1. tools/judge-log.sh by itself: every failure-marker form is found on a console and every
#     kind of kernel splat in kernel records; the lines a healthy boot prints are not, and
#     neither is alarming text that a program printed or that stands further on in a message.
#  2. tools/run-vm.sh: each marker form and each splat kind fails a run that is otherwise a
#     pass; so does a kernel log the init did not hand over, a forged hand-over, a log that
#     does not begin at the boot (a ring that wrapped), one with a gap, one cut short, a QEMU
#     that failed after WAY-DONE and a guest that did not power off. A program's text passes.
#  3. tools/instance/run-instance.sh: the same with the kernel log the payload disk's run.sh
#     saves: missing, truncated, not from the boot's first record, or holding a splat.
#  4. tools/judge-boot.sh by itself for the third way a kernel log reaches it, a journal
#     fetched by a walk, and for being called wrongly.
#  5. The walks' own judges (walks_test.py): each walk fetches the kernel log of every boot
#     and fails on a splat in it.
#
# Every case runs; the last line says how many did not give the expected verdict.
#
# The runners are run from a copy of tools/ under the scratch folder, so that everything they
# make (run folders, the stand-ins for a kernel, an initramfs and a prepared disk) stays there:
# suites that run at the same time look through the shared run folders, and must not meet these.
#
# Usage: sh tests/way-tools/run.sh
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
HERE=$(cd "$(dirname "$0")/../.." && pwd)
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$HERE/local/tmp/way-tools-test}
# The root the runners see: the copy of tools/, and local/ folders of its own.
WL=$SCRATCH/root
NAME=way-tools-test
INITRD=$WL/local/build/initramfs-$NAME.cpio.gz
BASE=$WL/local/build/instance/$NAME-base.qcow2
KERNEL=$SCRATCH/kernel-$NAME
MODULES=$WL/local/build/instance/modules-kernel-$NAME.img
PATH="$PATH:/usr/sbin:/sbin"

die() { echo "way-tools: $*" >&2; exit 2; }
[ -w /dev/kvm ] || die "the runners refuse to start without /dev/kvm, also for a stand-in"
for tool in qemu-img mkfs.ext4 debugfs sha256sum; do
    command -v "$tool" > /dev/null || die "$tool is needed to play a run"
done

mkdir -p "$SCRATCH/bin" "$SCRATCH/tmp" "$SCRATCH/case" "$SCRATCH/payload" \
    "$KERNEL/arch/x86/boot" "$WL/local/build/instance" "$WL/local/tmp"
export TMPDIR="$SCRATCH/tmp"
rm -rf "$WL/tools"
mkdir -p "$WL/tools/instance"
for file in run-vm.sh judge-log.sh judge-boot.sh kernel-out.sh instance/run-instance.sh instance/boot.sh \
    instance/image.env instance/screenshot.sh; do
    [ ! -f "$HERE/tools/$file" ] || cp "$HERE/tools/$file" "$WL/tools/$file"
done
: > "$KERNEL/arch/x86/boot/bzImage"
: > "$INITRD"
rm -f "$BASE"
qemu-img create -q -f qcow2 "$BASE" 1M
# Not older than the kernel image, or the runner would pack modules from a build that is not one.
: > "$MODULES"
printf '#!/bin/sh\nexit 0\n' > "$SCRATCH/payload/run.sh"

cat > "$SCRATCH/bin/qemu-system-x86_64" <<'STANDIN'
#!/bin/sh
# Stand-in for the runners' test: plays the prepared run in $WL_TOOLS_CASE, starts nothing.
printf '%s\n' "$*" > "$WL_TOOLS_CASE/arguments"
status=0
[ ! -f "$WL_TOOLS_CASE/status" ] || read -r status < "$WL_TOOLS_CASE/status"
log="" results="" payload=""
for argument in "$@"; do
    case "$argument" in
    *logfile=*) log=${argument##*logfile=} ;;
    file=*/results.img,*) results=${argument#file=}; results=${results%%,*} ;;
    file=*/payload.img,*) payload=${argument#file=}; payload=${payload%%,*} ;;
    esac
done
if [ -z "$log" ]; then
    # tools/run-vm.sh: the serial console is this program's output.
    cat "$WL_TOOLS_CASE/serial"
    exit "$status"
fi
# tools/instance/boot.sh: QEMU writes the console to a file. The payload disk's run.sh saves
# the kernel log on the results disk, ending with the record that names the run's token.
cat "$WL_TOOLS_CASE/serial" > "$log"
token=$(debugfs -R "cat /run.sh" "$payload" 2>/dev/null | sed -n 's/^echo "WAY-KMSG-LAST \([0-9a-f]*\)".*/\1/p')
if [ -f "$WL_TOOLS_CASE/kmsg" ]; then
    sed "s/@TOKEN@/$token/" "$WL_TOOLS_CASE/kmsg" > "$WL_TOOLS_CASE/kmsg.log"
    debugfs -w -R "write $WL_TOOLS_CASE/kmsg.log kmsg.log" "$results" > /dev/null 2>&1
fi
exit "$status"
STANDIN
chmod 755 "$SCRATCH/bin/qemu-system-x86_64"

# --- the lines -----------------------------------------------------------------------------
# One per line: a name without spaces, then the line as a log holds it.

# Failure markers, each a form some suite prints.
cat > "$SCRATCH/markers" <<'LINES'
space-form WAY-CONSENT FAILED approve
space-form-digit-in-the-suite WAY-W1 FAILED the unit did not start
space-form-colon WAY-HOOK FAILED: no oom kill was scored
space-form-quote WAY-AUDITQUOTE FAILED'
space-form-text-run-on WAY-RT FAILEDOVER to the second path
space-form-alone WAY-CONSENT FAILED
first-battery WAY-REDTEAM FAILED consent_limits_fixture setup exit 90
hyphen-form-rt WAY-RT-FAILED [engine/run-edges] (rt_engine.c:185): run_rows(in, 1, out, 0, &r): Invalid argument
hyphen-form-rt2 WAY-RT2-FAILED rt2_pool.c:300 victim issue: Input/output error
hyphen-form-rt3 WAY-RT3-FAILED consent table: issue as root: Resource temporarily unavailable
hyphen-form-colon WAY-RT-FAILED: a child
hyphen-form-comma WAY-RT2-FAILED, said the group
hyphen-form-alone WAY-RT3-FAILED
module-did-not-load WAY-MODULE FAILED way_engine_test.ko
LINES

# Lines that look like markers and are not: a longer word, a finding, a case that did not run,
# a marker inside a message, and the facts the instance prints about its units.
cat > "$SCRATCH/not-markers" <<'LINES'
longer-word WAY-RT-FAILEDNESS is not a verdict
longer-word-underscore WAY-RT2-FAILED_COUNT 0
open-finding-rt WAY-RT-OPEN RT-EN-1 [engine/hostile-files]: mutation at 9 bit 0 gave Device or resource busy
open-finding-rt2 WAY-RT2-OPEN RT2-AU-2 an innocent user's consent issue was refused EAGAIN 9 of 30 times
finding-first-battery WAY-REDTEAM FINDING S3:consent_rate_limit no EAGAIN inside the minute
not-run WAY-RT-NOTRUN [engine/interrupt] the hostile-model groups need an unsealed engine
marker-inside-a-message WAY-RT ok [audit] a record named WAY-RT-FAILED in its payload
marker-in-a-kernel-line [    1.000000] way: WAY-RT-FAILED is not a kernel message
instance-unit-count WAY-UNITS failed=0
exit-status-zero WAY-TEST exit=0
LINES

# Kernel splats, each the head line of one kind of report, as the kernel's message. The test
# puts the kernel's time stamp in front.
cat > "$SCRATCH/splats" <<'LINES'
panic Kernel panic - not syncing: Attempted to kill init! exitcode=0x0000000b
warn WARNING: security/way/core.c:120 at way_task_alloc+0x4c/0x90, CPU#2: rt/312
warn-older-form WARNING: CPU: 2 PID: 312 at security/way/core.c:120 way_task_alloc+0x4c/0x90
bug-null-dereference BUG: kernel NULL pointer dereference, address: 0000000000000010
bug-page-fault BUG: unable to handle page fault for address: ffffc90000a1b000
bug-on kernel BUG at mm/slub.c:4321!
oops Oops: 0002 [#1] SMP NOPTI
oops-general-protection Oops: general protection fault, probably for non-canonical address 0xdead000000000100: 0000 [#1] SMP NOPTI
fatal-exception-by-its-counter invalid opcode: 0000 [#1] SMP NOPTI
kasan BUG: KASAN: slab-use-after-free in way_consent_redeem+0x1c4/0x2a0
kfence BUG: KFENCE: out-of-bounds read in way_store_get+0x31/0x80
kcsan BUG: KCSAN: data-race in way_audit_append / way_audit_read
kmsan BUG: KMSAN: uninit-value in way_decide_ioctl+0x2a1/0x700
kmemleak kmemleak: 3 new suspected memory leaks (see /sys/kernel/debug/kmemleak)
ubsan-bounds UBSAN: array-index-out-of-bounds in drivers/way/engine/run.c:88:17
ubsan-shift UBSAN: shift-out-of-bounds in kernel/sched/core.c:1234:21
ubsan-alignment-in-own-code UBSAN: misaligned-access in /build/linux/security/way/audit.c:77:9
ubsan-alignment-elsewhere UBSAN: misaligned-access in /build/linux/drivers/acpi/acpica/rsutils.c:112:3
lockdep-circular WARNING: possible circular locking dependency detected
lockdep-recursive WARNING: possible recursive locking detected
lockdep-inconsistent WARNING: inconsistent lock state
lockdep-bad-unlock WARNING: bad unlock balance detected!
lockdep-held-to-user-space WARNING: lock held when returning to user space!
lockdep-rcu WARNING: suspicious RCU usage
lockdep-unregistered-key INFO: trying to register non-static key.
lockdep-limit BUG: MAX_LOCKDEP_CHAINS too low!
sleep-in-atomic BUG: sleeping function called from invalid context at kernel/locking/mutex.c:580
scheduling-while-atomic BUG: scheduling while atomic: rt/312/0x00000002
rcu-stall-self rcu: INFO: rcu_preempt self-detected stall on CPU
rcu-stall-other rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:
rcu-stall-expedited rcu: INFO: rcu_preempt detected expedited stalls on CPUs/tasks: { 1-.... } 21 jiffies s: 1 root: 0x2/.
soft-lockup watchdog: BUG: soft lockup - CPU#1 stuck for 26s! [rt:312]
hard-lockup watchdog: Watchdog detected hard LOCKUP on cpu 1
workqueue-lockup BUG: workqueue lockup - pool cpus=1 node=0 flags=0x0 nice=0 stuck for 31s!
hung-task INFO: task rt:312 blocked for more than 120 seconds.
bad-page BUG: Bad page state in process rt  pfn:1a2b3
unhandled-interrupt irq 11: nobody cared (try booting with the "irqpoll" option)
LINES

# What the kernel prints in healthy runs, as its message, taken from the archived logs of
# passing runs and from the kernel logs of the suites' own guests: none is a splat. Among them
# an out-of-memory kill (the hook suite provokes them, and it prints a call trace), a
# program's crash line, the lines that stand around any report (the report's head line is what
# is matched), and messages that carry a program's words further on.
cat > "$SCRATCH/healthy" <<'LINES'
pci-report-a-bug PCI: Using host bridge windows from ACPI; if necessary, use "pci=nocrs" and report a bug
lapic-nmi ACPI: LAPIC_NMI (acpi_id[0xff] dfl dfl lint[0x1])
stack-depth modprobe (103) used greatest stack depth: 13112 bytes left
clocksource-watchdog clocksource: Watchdog remote CPU 2 read timed out
warning-further-on Spectre V2 : WARNING: Unprivileged eBPF is enabled with eIBRS on, data leaks possible via Spectre v2 BHB attacks!
ext4-info EXT4-fs (vda1): INFO: recovery required on readonly filesystem
lockdep-banner rcu: 	RCU lockdep checking is enabled.
kunit-taint CPU: 1 UID: 0 PID: 88 Comm: kunit_try_catch Tainted: G                 N  7.3.4-way+ #1 PREEMPT(lazy)
kunit-taint-legend Tainted: [N]=TEST
audit-register-changed way: audit chain: TPM register 13 was changed by something else
kexec-short-file kexec-bzImage64: File is too short to be a bzImage
memory-group-kill Memory cgroup out of memory: Killed process 201 (hook_guest) total-vm:1052672kB, anon-rss:65536kB, file-rss:1024kB, shmem-rss:0kB, UID:0 pgtables:180kB oom_score_adj:0
oom-kill rt invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0
oom-kill-trace Call Trace:
oom-kill-victim Out of memory: Killed process 412 (rt) total-vm:1048576kB, anon-rss:917504kB
user-crash traps: rt[412] trap divide error ip:401bcd sp:7ffd0a1c2c40 error:0 in rt[1bcd,401000+b6000]
report-cut ------------[ cut here ]------------
report-end ---[ end trace ]---
program-name-in-an-audit-record audit: type=1400 audit(1.000:5): apparmor="DENIED" operation="open" comm="BUG: x" name="WARNING: y"
program-name-further-on process 'UBSAN: not a report' started with executable stack
LINES

# What programs print that looks alarming and is theirs to print: on a console none of it is
# the kernel's word, whatever it looks like, and none of it is a failure marker.
cat > "$SCRATCH/program" <<'LINES'
bug-as-data BUG: 14 open bugs in the tracker
panic-as-data Kernel panic is what this test waits for
warning-python WARNING:root:timeout reached, exiting
warning-cloud-init cloud-init[612]: 2026-11-17 08:53:57,123 - cc_resizefs.py[WARNING]: Device '/dev/root' did not exist
kernel-line-quoted [   12.345678] BUG: sleeping function called from invalid context at mm/slab.h:1
kernel-line-in-a-quote 7:[   12.345678] WARNING: possible circular locking dependency detected
journal-line-forged Nov 17 08:53:57 way-instance kernel: WARNING: a program logged this under the name kernel
scheduler-loader [SCX_BUG] kernel/bpf/sched/scx_way.c:55 (Permission denied)
battery-kernel-scan WAY-REDTEAM HELD way_kernel_warnings none in 912 kernel log records
LINES

FIRST='Linux version 7.3.4-way+ (way@waylinux) (gcc 15.2.0, GNU ld 2.46) #1 SMP PREEMPT_DYNAMIC'
# The init's secret of every prepared run, and the commitment it prints first.
SECRET=5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de
COMMIT=$(printf %s "$SECRET" | sha256sum | cut -c1-64)

cases=0
wrong=0
# expect <want> <got> <name>
expect() {
    cases=$((cases + 1))
    if [ "$1" = "$2" ]; then
        echo "way-tools: ok $3 ($2)"
    else
        wrong=$((wrong + 1))
        echo "way-tools: WRONG $3: $2, expected $1" >&2
    fi
}
: > "$SCRATCH/none"
# texts <table>: the lines of a table without their names.
texts() { cut -d' ' -f2- "$1"; }
# kmsg <first sequence number> <file of kernel messages> <last record's text>: the kernel log
# as /dev/kmsg gives it: the boot's first records, each message as a record of the kernel's
# (priority 4: facility 0), then the last record, which a program wrote (priority 13:
# facility 1). A message "@<priority> <text>" is a record of that priority.
kmsg() {
    awk -v seq="$1" -v first="$FIRST" -v last="$3" '
        BEGIN {
            printf "5,%d,0,-;%s\n", seq++, first
            printf "6,%d,0,-;Command line: console=ttyS0 panic=-1 log_buf_len=16M\n", seq++
            printf "6,%d,906827,-;Run /init as init process\n", seq++
        }
        {
            priority = 4
            if (match($0, /^@[0-9]+ /)) {
                priority = substr($0, 2, RLENGTH - 2)
                $0 = substr($0, RLENGTH + 1)
            }
            printf "%d,%d,%d,-;%s\n SUBSYSTEM=test\n", priority, seq++, 12345678 + NR, $0
        }
        END { if (last != "") printf "13,%d,13000000,-;%s\n", seq, last }
    ' "$2"
}

# --- 1. tools/judge-log.sh ------------------------------------------------------------------
# found <arguments>: what the lists say, as "clean", "found" or "error".
found() {
    status=0
    sh "$WL/tools/judge-log.sh" "$@" > "$SCRATCH/judge.out" 2>&1 || status=$?
    case "$status" in 0) echo clean ;; 1) echo found ;; *) echo error ;; esac
}
while read -r name line; do
    printf '%s\n' "WAY-BOOT kernel=7.3.4" "$line" > "$SCRATCH/one"
    got=$(found --console "$SCRATCH/one")
    [ "$got" != found ] || grep -q -F -x "marker: $line" "$SCRATCH/judge.out" || got="found, but not as a marker"
    expect found "$got" "judge-log marker $name"
    # A marker is a program's line: among kernel records it is nothing.
    expect clean "$(found --kernel "$SCRATCH/one")" "judge-log marker among kernel records: $name"
done < "$SCRATCH/markers"
while read -r name line; do
    printf '%s\n' "WAY-BOOT kernel=7.3.4" "$line" > "$SCRATCH/one"
    expect clean "$(found --console "$SCRATCH/one")" "judge-log not a marker: $name"
done < "$SCRATCH/not-markers"
while read -r name line; do
    printf '%s\n' "[    0.000000] $FIRST" "[   12.345678] $line" > "$SCRATCH/one"
    got=$(found --kernel "$SCRATCH/one")
    [ "$got" != found ] || grep -q -F -x "splat: [   12.345678] $line" "$SCRATCH/judge.out" || got="found, but not as a splat"
    expect found "$got" "judge-log splat $name"
    printf '%s\n' "$line" > "$SCRATCH/one"
    expect found "$(found --kernel "$SCRATCH/one")" "judge-log splat without a time stamp: $name"
    # The same words on a console are a program's until a kernel record says otherwise.
    printf '%s\n' "[   12.345678] $line" > "$SCRATCH/one"
    expect clean "$(found --console "$SCRATCH/one")" "judge-log splat words on a console: $name"
done < "$SCRATCH/splats"
while read -r name line; do
    printf '%s\n' "[    0.000000] $FIRST" "[   12.345678] $line" > "$SCRATCH/one"
    expect clean "$(found --kernel "$SCRATCH/one")" "judge-log healthy kernel record: $name"
done < "$SCRATCH/healthy"
while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/one"
    expect clean "$(found --console "$SCRATCH/one")" "judge-log a program's text: $name"
done < "$SCRATCH/program"
printf 'WAY-RT3-FAILED\r\n' > "$SCRATCH/one"
expect found "$(found --console "$SCRATCH/one")" "judge-log marker before a carriage return"
expect error "$(found --console "$SCRATCH/no-such-file")" "judge-log a file that is not there"
expect error "$(found "$SCRATCH/one")" "judge-log a file without its kind"

# --- 2. tools/run-vm.sh ---------------------------------------------------------------------
# vm_serial <file of test lines> <file of kernel messages> [first sequence number]: the
# console of a run that is a pass but for those lines. The kernel messages come where a test
# provokes them: not on the console while the test runs, and in the kernel log the guest's
# init hands over at the end.
vm_serial() {
    {
        echo "[    0.000000] $FIRST"
        echo "[    0.906827] Run /init as init process"
        echo "WAY-INIT commit=$COMMIT"
        echo "WAY-BOOT kernel=7.3.4-way+"
        cat "$1"
        echo "WAY-TEST exit=0"
        echo "WAY-KMSG-BEGIN"
        kmsg "${3:-0}" "$2" "WAY-KMSG-LAST $SECRET"
        echo "WAY-KMSG-END $SECRET"
        echo "WAY-DONE"
        echo "[   13.651785] reboot: Power down"
    } | sed 's/$/\r/' > "$SCRATCH/case/serial"
    rm -f "$SCRATCH/case/status"
}
# change <sed or awk command...>: the prepared console, changed.
change() {
    "$@" "$SCRATCH/case/serial" > "$SCRATCH/changed"
    cp "$SCRATCH/changed" "$SCRATCH/case/serial"
}
# vm <pass|fail> <name>: run tools/run-vm.sh on the prepared console.
vm() {
    got=pass
    PATH=$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 \
        sh "$WL/tools/run-vm.sh" "$NAME" > "$SCRATCH/run.out" 2>&1 || got=fail
    # The run folder the runner made holds a copy of the console and nothing else.
    log=$(sed -n 's/^run-vm: PASS (\(.*\))$/\1/p; s/^run-vm: FAIL, see \(.*\)$/\1/p' "$SCRATCH/run.out")
    if [ -z "$log" ]; then
        got="no verdict line"
    else
        cmp -s "$log" "$SCRATCH/case/serial" || got="$got on another log than the prepared one"
        rm -f "$log"
        rmdir "$(dirname "$log")" 2>/dev/null || got="$got, and files left in the run folder"
    fi
    expect "$1" "$got" "run-vm $2"
}

vm_serial "$SCRATCH/none" "$SCRATCH/none"
vm pass "a clean run"
if grep -q 'log_buf_len=' "$SCRATCH/case/arguments"; then got=asked; else got="not asked"; fi
expect asked "$got" "run-vm gives the kernel log a ring that tests do not fill (log_buf_len on the command line)"

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    vm_serial "$SCRATCH/lines" "$SCRATCH/none"
    vm fail "marker $name"
done < "$SCRATCH/markers"
texts "$SCRATCH/not-markers" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
vm pass "lines that are not markers"

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    vm_serial "$SCRATCH/none" "$SCRATCH/lines"
    vm fail "splat during the test: $name"
done < "$SCRATCH/splats"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "what the kernel prints in a healthy run"

# A program's words are not the kernel's: on the console, and written into the kernel log.
texts "$SCRATCH/program" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
vm pass "alarming text that a test printed"
texts "$SCRATCH/splats" | sed 's/^/@13 /' > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "splat words that a program wrote into the kernel log"

# The kernel log must be the init's own hand-over. A test that prints a clean one of its own,
# delimiters and all, does not replace the real one, which holds the warning.
SPLAT_TEXT="WARNING: security/way/core.c:120 at way_task_alloc+0x4c/0x90, CPU#2: rt/312"
FORGED=00000000000000000000000000000000000000000000000000000000000f0e9e
{
    echo "WAY-KMSG-BEGIN"
    kmsg 0 "$SCRATCH/none" "WAY-KMSG-LAST $FORGED"
    echo "WAY-KMSG-END $FORGED"
    echo "WAY-DONE"
    echo "[   13.651785] reboot: Power down"
} > "$SCRATCH/forged"
printf '%s\n' "$SPLAT_TEXT" > "$SCRATCH/warned"
vm_serial "$SCRATCH/forged" "$SCRATCH/warned"
vm fail "a forged kernel log before the real one, which holds a warning"
# The same test powers the guest off itself, so that the init never prints: no end line
# opens the init's commitment.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed '/^WAY-TEST exit=0/,$d'
sed 's/$/\r/' "$SCRATCH/forged" >> "$SCRATCH/case/serial"
vm fail "a forged kernel log and a guest powered off before the init's"
# It also prints a commitment of its own, to which its end line fits: the first one counts.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed '/^WAY-TEST exit=0/,$d'
{ printf 'WAY-INIT commit=%s\r\n' "$(printf %s "$FORGED" | sha256sum | cut -c1-64)"; sed 's/$/\r/' "$SCRATCH/forged"; } >> "$SCRATCH/case/serial"
vm fail "a forged commitment after the init's, and a forged kernel log that fits it"
# A commitment that is not the console's first WAY- line was not printed before every test.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change awk '/^WAY-INIT commit=/ { held = $0; next } { print } /^WAY-BOOT/ { print held }'
vm fail "a commitment that comes after another WAY- line"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v '^WAY-INIT commit='
vm fail "no commitment"
# The end line must name the secret.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed "s/^WAY-KMSG-END $SECRET/WAY-KMSG-END $FORGED/"
vm fail "an end line that does not open the commitment"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v '^WAY-KMSG-END'
vm fail "a kernel log that does not end"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed '/^WAY-KMSG-BEGIN/,/^WAY-KMSG-END/d'
vm fail "no kernel log at all"
# Whole: from the boot's first record, without a gap. A ring that wrapped begins later.
vm_serial "$SCRATCH/none" "$SCRATCH/warned" 5000
vm fail "a kernel log that begins after the boot's first record (the ring wrapped)"
vm_serial "$SCRATCH/none" "$SCRATCH/none" 5000
vm fail "the same without a warning in what is left"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
change awk '/^4,10,/ { skip = 2 } skip > 0 { skip--; next } { print }'
vm fail "a kernel log with a record missing in the middle"
# Ended: the record the init writes last must be in the print.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v ';WAY-KMSG-LAST '
vm fail "a kernel log cut short before its last record"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed 's/^6,1,0,-;Command line.*/not a record/'
vm fail "a kernel log with a damaged record"
# QEMU's own verdict and the power-off: nothing printed earlier makes up for them.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
echo 124 > "$SCRATCH/case/status"
vm fail "a time limit that ended QEMU after WAY-DONE"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
echo 1 > "$SCRATCH/case/status"
vm fail "a QEMU that failed after WAY-DONE"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v 'reboot: Power down'
vm fail "a guest that did not power off after WAY-DONE"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v '^WAY-DONE'
vm fail "a guest that did not print WAY-DONE"
# What failed a run before still does.
printf '[    0.000000] %s\r\nWAY-INIT commit=%s\r\nWAY-BOOT kernel=7.3.4\r\nWAY-RT ok [lsm] started\r\n' "$FIRST" "$COMMIT" > "$SCRATCH/case/serial"
vm fail "a guest that did not finish"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed 's/^WAY-TEST exit=0/WAY-TEST exit=3/'
vm fail "a test script that exits 3"

# --- 3. tools/instance/run-instance.sh ------------------------------------------------------
# instance_case <file of console lines> <file of kernel messages> [first sequence number]: a
# run that is a pass but for those lines. The payload service prints each of its lines after
# an empty one; the kernel log is what the payload disk's run.sh saves on the results disk,
# ending with the record that names the run's token (the stand-in puts the token in).
instance_case() {
    {
        echo "[    0.000000] $FIRST"
        echo "[    0.926226] Run /sbin/init as init process"
        echo "[  OK  ] Reached target multi-user.target - Multi-User System."
        printf '\nWAY-BOOT kernel=7.3.4-way+ state=running uptime=4.21\n'
        printf '\nWAY-UNITS failed=0\n\nWAY-PAYLOAD start\n'
        cat "$1"
        echo "WAY-KMSG saved status=0"
        printf '\nWAY-TEST exit=0\n\nWAY-DONE\n'
        echo "[    6.994905] reboot: Power down"
    } | sed 's/$/\r/' > "$SCRATCH/case/serial"
    kmsg "${3:-0}" "$2" "WAY-KMSG-LAST @TOKEN@" > "$SCRATCH/case/kmsg"
    rm -f "$SCRATCH/case/status"
}
# instance <pass|fail> <name>: run tools/instance/run-instance.sh on the prepared run.
instance() {
    got=pass
    PATH=$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 \
        WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M \
        sh "$WL/tools/instance/run-instance.sh" "$SCRATCH/payload" > "$SCRATCH/run.out" 2>&1 || got=fail
    log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p; s/^run-instance: FAIL (QEMU status [0-9]*), see \(.*\)$/\1/p' "$SCRATCH/run.out")
    if [ -z "$log" ]; then
        got="no verdict line: $(tail -n 1 "$SCRATCH/run.out")"
    else
        cmp -s "$log" "$SCRATCH/case/serial" || got="$got on another log than the prepared one"
        run=$(dirname "$log")
        rm -f "$run/serial.log" "$run/serial.txt" "$run/qemu.status" "$run/results/kmsg.log"
        rmdir "$run/results" "$run" 2>/dev/null || got="$got, and files left in the run folder"
    fi
    expect "$1" "$got" "run-instance $2"
}

instance_case "$SCRATCH/none" "$SCRATCH/none"
instance pass "a clean run"
if grep -q 'log_buf_len=' "$SCRATCH/case/arguments"; then got=asked; else got="not asked"; fi
expect asked "$got" "run-instance gives the kernel log a ring that payloads do not fill"

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    instance_case "$SCRATCH/lines" "$SCRATCH/none"
    instance fail "marker $name"
done < "$SCRATCH/markers"
texts "$SCRATCH/not-markers" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none"
instance pass "lines that are not markers"

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    instance_case "$SCRATCH/none" "$SCRATCH/lines"
    instance fail "splat during the payload, in the saved kernel log: $name"
done < "$SCRATCH/splats"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "what the kernel prints in a healthy run"
texts "$SCRATCH/program" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none"
instance pass "alarming text that a payload printed"
texts "$SCRATCH/splats" | sed 's/^/@13 /' > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "splat words that a program wrote into the kernel log"

# The saved kernel log must be there, whole and ended.
instance_case "$SCRATCH/none" "$SCRATCH/none"
rm -f "$SCRATCH/case/kmsg"
instance fail "a kernel log that did not come back"
# A results disk that filled up leaves the beginning of the log: the boot's first record is
# there and a later warning is not. The last record, which names the token, is missing.
printf '%s\n' "$SPLAT_TEXT" > "$SCRATCH/warned"
instance_case "$SCRATCH/none" "$SCRATCH/warned"
head -n 3 "$SCRATCH/case/kmsg" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/kmsg"
instance fail "a saved kernel log cut short before a warning"
instance_case "$SCRATCH/none" "$SCRATCH/none"
sed 's/@TOKEN@/00000000000000000000000000000000/' "$SCRATCH/case/kmsg" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/kmsg"
instance fail "a saved kernel log that ends with another run's token"
instance_case "$SCRATCH/none" "$SCRATCH/none" 5000
instance fail "a saved kernel log that begins after the boot's first record"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
awk '/^4,10,/ { skip = 2 } skip > 0 { skip--; next } { print }' "$SCRATCH/case/kmsg" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/kmsg"
instance fail "a saved kernel log with a record missing in the middle"
# What failed a run before still does.
instance_case "$SCRATCH/none" "$SCRATCH/none"
sed 's/^WAY-TEST exit=0/WAY-TEST exit=3/' "$SCRATCH/case/serial" > "$SCRATCH/changed"
cp "$SCRATCH/changed" "$SCRATCH/case/serial"
instance fail "a payload that exits 3"
instance_case "$SCRATCH/none" "$SCRATCH/none"
grep -v '^WAY-DONE' "$SCRATCH/case/serial" > "$SCRATCH/changed"
cp "$SCRATCH/changed" "$SCRATCH/case/serial"
instance fail "an instance that did not finish"
instance_case "$SCRATCH/none" "$SCRATCH/none"
echo 124 > "$SCRATCH/case/status"
instance fail "a time limit that ended QEMU after WAY-DONE"

# --- 4. tools/judge-boot.sh -----------------------------------------------------------------
# boot <pass|fail|usage> <name> <arguments...>: what the judge of one boot says.
boot() {
    want=$1 what=$2
    shift 2
    status=0
    sh "$WL/tools/judge-boot.sh" --name case "$@" > "$SCRATCH/judge.out" 2>&1 || status=$?
    case "$status" in 0) got=pass ;; 1) got=fail ;; 2) got=usage ;; *) got="status $status" ;; esac
    expect "$want" "$got" "judge-boot $what"
}
B=$SCRATCH/boot
mkdir -p "$B"
# journal <file of kernel messages> <end line>: what a walk fetches from an installed system:
# the journal's kernel records of the boot, then the end line.
journal() {
    {
        echo "[    0.000000] way-instance kernel: $FIRST"
        echo "[    0.926226] way-instance kernel: Run /sbin/init as init process"
        awk '{ printf "[   12.%06d] way-instance kernel: %s\n", NR, $0 }' "$1"
        [ -z "$2" ] || echo "$2"
        printf '\nWAY-CMD-7:0\n'
    } > "$B/journal"
}
END_LINE="WAY-JOURNAL-END status=0 missed=0"
printf '[    0.000000] %s\r\nway-instance login: wayuser\r\nPassword:\r\nwayuser@way-instance:~$ \r\n' "$FIRST" > "$B/console"
journal "$SCRATCH/none" "$END_LINE"
boot pass "a fetched journal" --console "$B/console" --journal "$B/journal"
while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    journal "$SCRATCH/lines" "$END_LINE"
    boot fail "a splat in a fetched journal: $name" --console "$B/console" --journal "$B/journal"
done < "$SCRATCH/splats"
grep -q -F "splat: [   12.000001] irq 11: nobody cared" "$SCRATCH/judge.out" || expect named "not named" "judge-boot names the splat it found"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
journal "$SCRATCH/lines" "$END_LINE"
boot pass "what the kernel prints in a healthy run, in a fetched journal" --console "$B/console" --journal "$B/journal"
journal "$SCRATCH/none" ""
boot fail "a fetched journal cut short (no end line)" --console "$B/console" --journal "$B/journal"
journal "$SCRATCH/none" "WAY-JOURNAL-END status=1 missed=0"
boot fail "a journal whose reader failed" --console "$B/console" --journal "$B/journal"
journal "$SCRATCH/none" "WAY-JOURNAL-END status=0 missed=2"
boot fail "a journal that missed kernel messages" --console "$B/console" --journal "$B/journal"
journal "$SCRATCH/none" "$END_LINE"
grep -v ' kernel: Linux version ' "$B/journal" > "$B/late"
boot fail "a fetched journal that does not begin at the boot" --console "$B/console" --journal "$B/late"
printf '%s\n' "$END_LINE" > "$B/no-records"
boot fail "a fetched journal without a kernel record" --console "$B/console" --journal "$B/no-records"
: > "$B/empty"
boot fail "a fetched journal that is empty" --console "$B/console" --journal "$B/empty"
boot fail "a fetched journal that is not there" --console "$B/console" --journal "$B/no-such-file"
{ cat "$B/console"; printf 'WAY-RT3-FAILED a child\r\n'; } > "$B/console-marker"
boot fail "a failure marker on the console" --console "$B/console-marker" --journal "$B/journal"
{ cat "$B/console"; printf '%s\r\n' "[    3.512345] BUG: a line a program printed on the console"; } > "$B/console-program"
boot pass "alarming text on the console, with a clean kernel log" --console "$B/console-program" --journal "$B/journal"
boot fail "a console that is not there" --console "$B/no-such-file" --journal "$B/journal"
# A boot cannot be judged without its kernel log, nor without its console.
boot usage "no kernel log named" --console "$B/console"
boot usage "two kernel logs named" --console "$B/console" --printed --journal "$B/journal"
boot usage "a saved kernel log without its token" --console "$B/console" --kmsg "$B/journal"
boot usage "no console named" --journal "$B/journal"

# --- 5. the walks ---------------------------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-tools/walks_test.py" || status=$?
expect 0 "$status" "the walks' kernel-log judges (walks_test.py, exit status)"

if [ "$wrong" -ne 0 ]; then
    echo "way-tools: FAIL ($wrong of $cases cases gave another verdict than expected)" >&2
    exit 1
fi
echo "way-tools: PASS ($cases cases)"
