#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the two shared runners' verdicts: which runs pass and which fail.
#
# No guest and no kernel. A stand-in named qemu-system-x86_64, first on PATH for this script
# only, plays a prepared run: for tools/run-vm.sh it prints a serial log; for
# tools/instance/run-instance.sh it writes the serial log where QEMU would and puts the saved
# kernel log and journal on the results disk, as the instance's payload service does. The
# runners then judge that run exactly as they judge a guest's.
#
#  1. tools/judge-log.sh by itself: every failure-marker form and every kind of kernel splat
#     is found, and the lines a healthy boot prints are not.
#  2. tools/run-vm.sh: each marker form and each splat kind fails a run that is otherwise a
#     pass; a splat counts where a test provokes it (in the kernel log printed at the end) and
#     at boot; a run without that print, or with one that begins later than the console
#     ended, fails.
#  3. tools/instance/run-instance.sh: the same, with the splat in the saved kernel log, in the
#     saved journal or on the console; a run whose kernel log did not come back, or came back
#     with records lost that neither the console nor the journal holds, fails.
#  4. tools/judge-boot.sh by itself, the one judge of a boot that both runners and every walk
#     call: the three ways a kernel log reaches it (printed on the console, saved by the
#     guest, fetched as a journal), each failing on a splat, on a log that is not there and
#     on a log with a gap.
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
for tool in qemu-img mkfs.ext4 debugfs; do
    command -v "$tool" > /dev/null || die "$tool is needed to play an instance run"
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
log="" results=""
for argument in "$@"; do
    case "$argument" in
    *logfile=*) log=${argument##*logfile=} ;;
    file=*/results.img,*) results=${argument#file=}; results=${results%%,*} ;;
    esac
done
if [ -z "$log" ]; then
    # tools/run-vm.sh: the serial console is this program's output.
    cat "$WL_TOOLS_CASE/serial"
    exit 0
fi
# tools/instance/boot.sh: QEMU writes the console to a file, the guest fills the results disk.
cat "$WL_TOOLS_CASE/serial" > "$log"
for saved in dmesg.log journal.log; do
    [ -f "$WL_TOOLS_CASE/$saved" ] || continue
    debugfs -w -R "write $WL_TOOLS_CASE/$saved $saved" "$results" > /dev/null 2>&1
done
exit 0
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

# What healthy runs print, taken from the archived logs of passing runs and from the kernel
# logs of the suites' own guests: none is a splat. The last entries are an out-of-memory kill
# (the hook suite provokes them, and it prints a call trace), a user program's own crash, and
# the lines that stand around any report (they are not what is matched: the report's head
# line is).
cat > "$SCRATCH/healthy" <<'LINES'
pci-report-a-bug [    0.412345] PCI: Using host bridge windows from ACPI; if necessary, use "pci=nocrs" and report a bug
lapic-nmi [    0.012345] ACPI: LAPIC_NMI (acpi_id[0xff] dfl dfl lint[0x1])
stack-depth [    1.311009] modprobe (103) used greatest stack depth: 13112 bytes left
clocksource-watchdog [    5.123456] clocksource: Watchdog remote CPU 2 read timed out
warning-further-on [    0.212345] Spectre V2 : WARNING: Unprivileged eBPF is enabled with eIBRS on, data leaks possible via Spectre v2 BHB attacks!
ext4-info [    0.906766] EXT4-fs (vda1): INFO: recovery required on readonly filesystem
lockdep-banner [    0.000000] rcu: 	RCU lockdep checking is enabled.
user-warning-cloud-init cloud-init[612]: 2026-11-17 08:53:57,123 - cc_resizefs.py[WARNING]: Device '/dev/root' did not exist. cannot resize
user-warning-python way-instance update-notifier.desktop[2211]: WARNING:root:timeout reached, exiting
user-warning-egl way-instance way-launch[1702]: libEGL warning: failed to get driver name for fd -1
scheduler-loader [SCX_BUG] kernel/bpf/sched/scx_way.c:55 (Permission denied)
battery-kernel-scan WAY-REDTEAM HELD way_kernel_warnings none in 912 kernel log records
engine-kernel-scan WAY-ENGINE kernel-log new_lines=12 warnings_or_engine_lines=0
kunit-taint [    2.012345] CPU: 1 UID: 0 PID: 88 Comm: kunit_try_catch Tainted: G                 N  7.3.4-way+ #1 PREEMPT(lazy)
kunit-taint-legend [    2.012346] Tainted: [N]=TEST
audit-register-changed [    3.539944] way: audit chain: TPM register 13 was changed by something else
kexec-short-file [  123.514154] kexec-bzImage64: File is too short to be a bzImage
memory-group-kill [   20.223456] Memory cgroup out of memory: Killed process 201 (hook_guest) total-vm:1052672kB, anon-rss:65536kB, file-rss:1024kB, shmem-rss:0kB, UID:0 pgtables:180kB oom_score_adj:0
oom-kill [   20.123456] rt invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0
oom-kill-trace [   20.123460] Call Trace:
oom-kill-victim [   20.123999] Out of memory: Killed process 412 (rt) total-vm:1048576kB, anon-rss:917504kB
user-crash [   10.123456] traps: rt[412] trap divide error ip:401bcd sp:7ffd0a1c2c40 error:0 in rt[1bcd,401000+b6000]
report-cut [    0.004000] ------------[ cut here ]------------
report-end [    0.004050] ---[ end trace ]---
LINES

STAMP='[   12.345678] '
FIRST='[    0.000000] Linux version 7.3.4-way+ (way@waylinux) (gcc 15.2.0, GNU ld 2.46) #1 SMP PREEMPT_DYNAMIC'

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

# --- 1. tools/judge-log.sh ------------------------------------------------------------------
# found <file>...: what the judge says of these files, as "clean", "found" or "error".
found() {
    status=0
    sh "$WL/tools/judge-log.sh" "$@" > "$SCRATCH/judge.out" 2>&1 || status=$?
    case "$status" in 0) echo clean ;; 1) echo found ;; *) echo error ;; esac
}
if [ -f "$WL/tools/judge-log.sh" ]; then
    while read -r name line; do
        printf '%s\n' "WAY-BOOT kernel=7.3.4" "$line" > "$SCRATCH/one.log"
        got=$(found "$SCRATCH/one.log")
        [ "$got" != found ] || grep -q -F -x "marker: $line" "$SCRATCH/judge.out" || got="found, but not as a marker"
        expect found "$got" "judge-log marker $name"
    done < "$SCRATCH/markers"
    while read -r name line; do
        printf '%s\n' "WAY-BOOT kernel=7.3.4" "$line" > "$SCRATCH/one.log"
        expect clean "$(found "$SCRATCH/one.log")" "judge-log not a marker: $name"
    done < "$SCRATCH/not-markers"
    while read -r name line; do
        printf '%s\n' "$FIRST" "$STAMP$line" > "$SCRATCH/one.log"
        got=$(found "$SCRATCH/one.log")
        [ "$got" != found ] || grep -q -F -x "splat: $STAMP$line" "$SCRATCH/judge.out" || got="found, but not as a splat"
        expect found "$got" "judge-log splat $name"
        # The same as a journal holds it.
        printf '%s\n' "Nov 17 08:53:57 way-instance kernel: $line" > "$SCRATCH/one.journal"
        expect found "$(found --journal "$SCRATCH/one.journal")" "judge-log splat in a journal: $name"
    done < "$SCRATCH/splats"
    while read -r name line; do
        printf '%s\n' "$FIRST" "$line" > "$SCRATCH/one.log"
        expect clean "$(found "$SCRATCH/one.log")" "judge-log healthy: $name"
    done < "$SCRATCH/healthy"
    # A journal: the kernel's lines are read, a program's are not, whatever they say.
    printf '%s\n' "Nov 17 08:53:57 way-instance gnome-shell[1800]: BUG: a program's word" \
        "Nov 17 08:53:58 way-instance way-ask[1900]: Oops: so is this, kernel: WARNING: and this" \
        > "$SCRATCH/one.journal"
    expect clean "$(found --journal "$SCRATCH/one.journal")" "judge-log a program's lines in a journal"
    # A carriage return at the end of each line, as a serial console has it.
    printf 'WAY-RT3-FAILED\r\n' > "$SCRATCH/one.log"
    expect found "$(found "$SCRATCH/one.log")" "judge-log marker before a carriage return"
    expect error "$(found "$SCRATCH/no-such-file")" "judge-log a file that is not there"
else
    expect present absent "tools/judge-log.sh"
fi

# --- 2. tools/run-vm.sh ---------------------------------------------------------------------
# vm_serial <file of test lines> <file of kernel lines>: the console of a run that is a pass
# but for those lines. The kernel lines come where a test provokes them: not on the console
# while the test runs, and in the kernel log the guest's init prints at the end.
vm_serial() {
    {
        echo "$FIRST"
        echo "[    0.000000] Command line: console=ttyS0 panic=-1 way.dmesg"
        echo "[    0.906827] Run /init as init process"
        echo "WAY-BOOT kernel=7.3.4-way+"
        cat "$1"
        echo "WAY-TEST exit=0"
        echo "WAY-DMESG-BEGIN"
        echo "$FIRST"
        echo "[    0.000000] Command line: console=ttyS0 panic=-1 way.dmesg"
        echo "[    0.906827] Run /init as init process"
        cat "$2"
        echo "WAY-DMESG-END"
        echo "WAY-DONE"
    } | sed 's/$/\r/' > "$SCRATCH/case/serial"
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
: > "$SCRATCH/none"

vm_serial "$SCRATCH/none" "$SCRATCH/none"
vm pass "a clean run"
if grep -q 'way\.dmesg' "$SCRATCH/case/arguments"; then got=asked; else got="not asked"; fi
expect asked "$got" "run-vm asks the guest for its kernel log (way.dmesg on the command line)"

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    vm_serial "$SCRATCH/lines" "$SCRATCH/none"
    vm fail "marker $name"
done < "$SCRATCH/markers"
cut -d' ' -f2- "$SCRATCH/not-markers" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
vm pass "lines that are not markers"

while read -r name line; do
    printf '%s\n' "$STAMP$line" > "$SCRATCH/lines"
    vm_serial "$SCRATCH/none" "$SCRATCH/lines"
    vm fail "splat during the test: $name"
done < "$SCRATCH/splats"
# The same report at boot, where the console shows it as it happens.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
{ printf '%s\r\n' "[    0.512345] WARNING: possible circular locking dependency detected"; cat "$SCRATCH/case/serial"; } > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/serial"
vm fail "splat at boot, on the console"
# A test that quotes the kernel log shows the splat too.
printf '%s\n' "WAY-RT-KERNEL-BEGIN" "7:${STAMP}BUG: sleeping function called from invalid context at mm/slab.h:1" "WAY-RT-KERNEL-END" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
vm fail "splat quoted by the test"

cut -d' ' -f2- "$SCRATCH/healthy" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "what a healthy run prints, in the kernel log"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
vm pass "what a healthy run prints, on the console"

# Without the kernel log the judge has not seen what the test provoked.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
grep -v '^WAY-DMESG-END' "$SCRATCH/case/serial" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/serial"
vm fail "a kernel log that does not end"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
sed '/^WAY-DMESG-BEGIN/,/^WAY-DMESG-END/d' "$SCRATCH/case/serial" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/serial"
vm fail "no kernel log at all"
# The ring was overwritten (the debug variant fills it at boot). When the print begins with a
# record the console had shown, nothing is lost: the console holds what the ring dropped.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
awk '/^WAY-DMESG-BEGIN/ { print; skip = 2; next } skip > 0 { skip--; next } { print }' \
    "$SCRATCH/case/serial" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/serial"
vm pass "a kernel log overwritten at its beginning, which the console had shown"
# When it begins later than the console ended, the records between were never seen.
awk '/^WAY-DMESG-BEGIN/ { print; skip = 1; next } skip > 0 { skip--; next } { print }' \
    "$SCRATCH/case/serial" > "$SCRATCH/lines"
printf '%s\n' "[   30.123456] rt (407) used greatest stack depth: 10680 bytes left" > "$SCRATCH/later"
awk -v later="$SCRATCH/later" '{ print } /^WAY-DMESG-BEGIN/ { while ((getline line < later) > 0) print line "\r" }' \
    "$SCRATCH/lines" > "$SCRATCH/case/serial"
vm fail "a kernel log overwritten past what the console had shown"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
awk '/^WAY-DMESG-BEGIN/ { print; skip = 3; next } skip > 0 { skip--; next } { print }' \
    "$SCRATCH/case/serial" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/serial"
vm fail "an empty kernel log"
# What failed a run before still does.
printf 'WAY-BOOT kernel=7.3.4\r\nWAY-RT ok [lsm] started\r\n' > "$SCRATCH/case/serial"
vm fail "a guest that did not finish"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
sed 's/^WAY-TEST exit=0/WAY-TEST exit=3/' "$SCRATCH/case/serial" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/serial"
vm fail "a test script that exits 3"

# --- 3. tools/instance/run-instance.sh ------------------------------------------------------
# instance_case <file of console lines> <file of kernel lines> <file of journal lines>: a run
# that is a pass but for those lines. The payload service prints each of its lines after an
# empty one; the kernel log and the journal are what it saves on the results disk.
instance_case() {
    rm -f "$SCRATCH/case/dmesg.log" "$SCRATCH/case/journal.log"
    {
        echo "$FIRST"
        echo "[    0.926226] Run /sbin/init as init process"
        echo "[  OK  ] Reached target multi-user.target - Multi-User System."
        printf '\nWAY-BOOT kernel=7.3.4-way+ state=running uptime=4.21\n'
        printf '\nWAY-UNITS failed=0\n\nWAY-PAYLOAD start\n'
        cat "$1"
        printf '\nWAY-TEST exit=0\n\nWAY-DONE\n'
        echo "[    6.994905] reboot: Power down"
    } | sed 's/$/\r/' > "$SCRATCH/case/serial"
    {
        echo "$FIRST"
        echo "[    0.926226] Run /sbin/init as init process"
        cat "$2"
        echo "[    2.071628] EXT4-fs (vda1): re-mounted r/w."
    } > "$SCRATCH/case/dmesg.log"
    {
        echo "Nov 17 08:53:51 way-instance kernel: ${FIRST#*] }"
        echo "Nov 17 08:53:52 way-instance systemd[1]: Reached target multi-user.target - Multi-User System."
        cat "$3"
    } > "$SCRATCH/case/journal.log"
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
        rm -f "$run/serial.log" "$run/serial.txt" "$run/qemu.status" \
            "$run/results/dmesg.log" "$run/results/journal.log"
        rmdir "$run/results" "$run" 2>/dev/null || got="$got, and files left in the run folder"
    fi
    expect "$1" "$got" "run-instance $2"
}

instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
instance pass "a clean run"

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    instance_case "$SCRATCH/lines" "$SCRATCH/none" "$SCRATCH/none"
    instance fail "marker $name"
done < "$SCRATCH/markers"
cut -d' ' -f2- "$SCRATCH/not-markers" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none" "$SCRATCH/none"
instance pass "lines that are not markers"

while read -r name line; do
    printf '%s\n' "$STAMP$line" > "$SCRATCH/lines"
    instance_case "$SCRATCH/none" "$SCRATCH/lines" "$SCRATCH/none"
    instance fail "splat during the payload, in the saved kernel log: $name"
done < "$SCRATCH/splats"
# The ring was overwritten after the splat: the journal still holds the kernel's line.
printf '%s\n' "Nov 17 08:54:03 way-instance kernel: WARNING: possible circular locking dependency detected" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/lines"
instance fail "splat in the saved journal alone"
printf '%s\n' "[    0.512345] BUG: sleeping function called from invalid context at mm/slab.h:1" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none" "$SCRATCH/none"
instance fail "splat at boot, on the console"
# The start-up messages share the console: a kernel line can begin in the middle of one.
printf '%s\n' "         Mounting sys-kernel-debug.moun[    1.512345] WARNING: kernel/x.c:9 at f+0x1/0x2, CPU#0: systemd/1" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none" "$SCRATCH/none"
instance fail "splat in the middle of a console line"

cut -d' ' -f2- "$SCRATCH/healthy" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/lines" "$SCRATCH/none"
instance pass "what a healthy run prints, on the console and in the kernel log"
printf '%s\n' "Nov 17 08:54:03 way-instance gnome-shell[1800]: BUG: a program's word" \
    "Nov 17 08:54:04 way-instance update-notifier.desktop[2211]: WARNING:root:timeout reached, exiting" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/lines"
instance pass "a program's lines in the journal"

instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
rm -f "$SCRATCH/case/dmesg.log"
instance fail "a kernel log that did not come back"
# The ring was overwritten. Nothing is lost when the saved log begins with a record the
# console had shown, or when the journal holds the kernel's lines from the boot's first.
instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
sed 1d "$SCRATCH/case/dmesg.log" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/dmesg.log"
grep -v ' kernel: Linux version ' "$SCRATCH/case/journal.log" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/journal.log"
instance pass "a kernel log overwritten at its beginning, which the console had shown"
instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
sed 1,2d "$SCRATCH/case/dmesg.log" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/dmesg.log"
instance pass "a kernel log overwritten past the console, with a journal from the boot's first line"
grep -v ' kernel: Linux version ' "$SCRATCH/case/journal.log" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/journal.log"
instance fail "a kernel log overwritten past the console, and a journal that begins later"
rm -f "$SCRATCH/case/journal.log"
instance fail "a kernel log overwritten past the console, and no journal"
# What failed a run before still does.
instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
sed 's/^WAY-TEST exit=0/WAY-TEST exit=3/' "$SCRATCH/case/serial" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/serial"
instance fail "a payload that exits 3"
instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
grep -v '^WAY-DONE' "$SCRATCH/case/serial" > "$SCRATCH/lines"
cp "$SCRATCH/lines" "$SCRATCH/case/serial"
instance fail "an instance that did not finish"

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
if [ -f "$WL/tools/judge-boot.sh" ]; then
    B=$SCRATCH/boot
    mkdir -p "$B"
    SPLAT_LINE="${STAMP}WARNING: possible circular locking dependency detected"
    # The kernel log printed on the console (the small guest and the signed test images).
    vm_serial "$SCRATCH/none" "$SCRATCH/none"
    cp "$SCRATCH/case/serial" "$B/printed"
    boot pass "a printed kernel log" --console "$B/printed" --printed
    printf '%s\n' "$SPLAT_LINE" > "$SCRATCH/lines"
    vm_serial "$SCRATCH/none" "$SCRATCH/lines"
    boot fail "a splat in a printed kernel log" --console "$SCRATCH/case/serial" --printed
    grep -q -F "splat: $SPLAT_LINE" "$SCRATCH/judge.out" || expect named "not named" "judge-boot names the splat it found"
    grep -v '^WAY-DMESG-END' "$B/printed" > "$B/unfinished"
    boot fail "a printed kernel log that does not end" --console "$B/unfinished" --printed
    sed '/^WAY-DMESG-BEGIN/,/^WAY-DMESG-END/d' "$B/printed" > "$B/unprinted"
    boot fail "a console without the print it was told of" --console "$B/unprinted" --printed
    # The kernel log saved by the guest (the instance), with and without its journal.
    instance_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
    cp "$SCRATCH/case/serial" "$B/console"
    cp "$SCRATCH/case/dmesg.log" "$B/dmesg"
    cp "$SCRATCH/case/journal.log" "$B/journal"
    boot pass "a saved kernel log" --console "$B/console" --dmesg "$B/dmesg"
    boot pass "a saved kernel log and a journal" --console "$B/console" --dmesg "$B/dmesg" --journal "$B/journal"
    { cat "$B/dmesg"; echo "$SPLAT_LINE"; } > "$B/dmesg-splat"
    boot fail "a splat in a saved kernel log" --console "$B/console" --dmesg "$B/dmesg-splat"
    boot fail "a saved kernel log that is not there" --console "$B/console" --dmesg "$B/no-such-file" --journal "$B/journal"
    : > "$B/empty"
    boot fail "a saved kernel log that is empty" --console "$B/console" --dmesg "$B/empty"
    sed 1,2d "$B/dmesg" > "$B/dmesg-late"
    boot fail "a saved kernel log that begins after the console ended" --console "$B/console" --dmesg "$B/dmesg-late"
    boot pass "the same with a journal from the boot's first line" --console "$B/console" --dmesg "$B/dmesg-late" --journal "$B/journal"
    # The kernel log fetched as a journal (the walks of installed images).
    boot pass "a fetched journal" --console "$B/console" --journal "$B/journal"
    { cat "$B/journal"; echo "Nov 17 08:54:03 way-instance kernel: WARNING: security/way/core.c:120 at way_task_alloc+0x4c/0x90, CPU#2: rt/312"; } > "$B/journal-splat"
    boot fail "a splat in a fetched journal" --console "$B/console" --journal "$B/journal-splat"
    { cat "$B/journal"; echo "Nov 17 08:54:03 way-instance gnome-shell[1800]: BUG: a program's word"; } > "$B/journal-program"
    boot pass "a program's line in a fetched journal" --console "$B/console" --journal "$B/journal-program"
    grep -v ' kernel: Linux version ' "$B/journal" > "$B/journal-late"
    boot fail "a fetched journal that does not begin at the boot" --console "$B/console" --journal "$B/journal-late"
    boot fail "a fetched journal that is empty" --console "$B/console" --journal "$B/empty"
    boot fail "a fetched journal that is not there" --console "$B/console" --journal "$B/no-such-file"
    { cat "$B/console"; printf '%s\r\n' "[    3.512345] BUG: kernel NULL pointer dereference, address: 0000000000000010"; } > "$B/console-splat"
    boot fail "a splat on the console alone" --console "$B/console-splat" --journal "$B/journal"
    { cat "$B/console"; printf 'WAY-RT3-FAILED a child\r\n'; } > "$B/console-marker"
    boot fail "a failure marker on the console" --console "$B/console-marker" --journal "$B/journal"
    boot fail "a console that is not there" --console "$B/no-such-file" --journal "$B/journal"
    # A boot cannot be judged without its kernel log, nor without its console.
    boot usage "no kernel log named" --console "$B/console"
    boot usage "no console named" --journal "$B/journal"
else
    expect present absent "tools/judge-boot.sh"
fi

# --- 5. the walks ---------------------------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-tools/walks_test.py" || status=$?
expect 0 "$status" "the walks' kernel-log judges (walks_test.py, exit status)"

if [ "$wrong" -ne 0 ]; then
    echo "way-tools: FAIL ($wrong of $cases cases gave another verdict than expected)" >&2
    exit 1
fi
echo "way-tools: PASS ($cases cases)"
