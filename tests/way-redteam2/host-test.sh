#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side tests of the second battery's runner: no guest, no kernel, no attack program run.
#
#  1. the battery compiles against the kernel tree's headers without a warning;
#  2. the dispatcher (the real guest/rt2_main.c, linked with stand-ins for the groups) runs
#     several groups in the order given, and refuses an unknown name, a name given twice and
#     "all" beside a name, with nothing run;
#  3. groups.sh and rt2_main.c name the same groups in the same order;
#  4. judge.sh passes the logs it should and fails the others;
#  5. run.sh end to end, with a stand-in for qemu that prints what the dispatcher prints for
#     the groups run.sh packed: a run of several groups passes, a run that did other groups
#     than the ones asked for fails, and an unknown group fails before anything is started.
#
# Usage: sh tests/way-redteam2/host-test.sh
#   WL_KERNEL_SRC          kernel tree with the Way headers (default linux/)
#   WL_RT2_HOST_SCRATCH    scratch folder (default local/tmp/way-redteam2-host)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE=$WL/tests/way-redteam2
SCRATCH=${WL_RT2_HOST_SCRATCH:-$WL/local/tmp/way-redteam2-host}
NAME=way-redteam2-host
INITRD=$WL/local/build/initramfs-$NAME.cpio.gz
export TMPDIR="$SCRATCH"
mkdir -p "$SCRATCH/bin" "$SCRATCH/kernel/arch/x86/boot"

checks=0
fail() { echo "rt2-host-test: FAIL $*" >&2; exit 1; }
ok() { checks=$((checks + 1)); echo "rt2-host-test: ok $*"; }

# 1. The battery compiles, quietly.
WL_RT2_SCRATCH=$SCRATCH sh "$HERE/build.sh" > "$SCRATCH/build.out" 2> "$SCRATCH/build.err" ||
    fail "build.sh: $(cat "$SCRATCH/build.err")"
[ ! -s "$SCRATCH/build.err" ] || fail "build.sh printed warnings: $(cat "$SCRATCH/build.err")"
ok "the battery compiles without a warning"

# 2. The dispatcher.
gcc -O1 -D_GNU_SOURCE -Wall -Wextra -Werror -I "$SCRATCH/include" -o "$SCRATCH/rt2-stub" \
    "$HERE/guest/rt2_main.c" "$HERE/host/stub_groups.c"
. "$HERE/groups.sh"
# dispatch <expected exit status> <expected stub lines, in order> [groups...]
dispatch() {
    want_status=$1 want_ran=$2
    shift 2
    status=0
    "$SCRATCH/rt2-stub" "$@" > "$SCRATCH/dispatch.out" 2>&1 || status=$?
    ran=$(sed -n 's/^stub //p' "$SCRATCH/dispatch.out" | tr '\n' ' ' | sed 's/ $//')
    [ "$status" = "$want_status" ] && [ "$ran" = "$want_ran" ] ||
        fail "rt2 $*: status $status ran '$ran', expected status $want_status ran '$want_ran'"
}
dispatch 0 "$RT2_GROUP_NAMES"
grep -qx "WAY-RT2 done all failed=0" "$SCRATCH/dispatch.out" || fail "rt2: no finish line for all"
dispatch 0 "$RT2_GROUP_NAMES" all
dispatch 0 "pool oracle" pool oracle
grep -qx "WAY-RT2 done pool oracle failed=0" "$SCRATCH/dispatch.out" || fail "rt2 pool oracle: finish line"
grep -qx "WAY-RT2 group oracle done rc=0" "$SCRATCH/dispatch.out" || fail "rt2 pool oracle: group line"
dispatch 0 "regress wedge handoff" regress wedge handoff
ok "several groups run in the order given"
for bad in "bogus" "pool bogus" "bogus pool" "pool pool" "all pool" "pool all" "Pool" ""; do
    # shellcheck disable=SC2086
    if [ -n "$bad" ]; then dispatch 2 "" $bad; else dispatch 2 "" ""; fi
    grep -q "^WAY-RT2-FAILED " "$SCRATCH/dispatch.out" || fail "rt2 $bad: no failure line"
    grep -qx "WAY-RT2 done nothing failed=1" "$SCRATCH/dispatch.out" || fail "rt2 $bad: finish line"
    ! grep -q "failed=0" "$SCRATCH/dispatch.out" || fail "rt2 $bad: printed failed=0"
done
ok "an unknown name, a name twice and 'all' beside a name run nothing and fail"
RT2_STUB_FAIL=wedge dispatch 1 "$RT2_GROUP_NAMES"
grep -qx "WAY-RT2 group wedge done rc=1" "$SCRATCH/dispatch.out" &&
    grep -qx "WAY-RT2 done all failed=1" "$SCRATCH/dispatch.out" || fail "a failing group: lines"
ok "a failing group fails the run and the rest still runs"

# 3. One list of groups.
in_c=$(sed -n 's/^\t{ "\([a-z0-9]*\)", rt2_[a-z0-9]*_group },$/\1/p' "$HERE/guest/rt2_main.c" | tr '\n' ' ' | sed 's/ $//')
[ "$in_c" = "$RT2_GROUP_NAMES" ] || fail "groups.sh has '$RT2_GROUP_NAMES', rt2_main.c has '$in_c'"
ok "groups.sh and rt2_main.c name the same groups"

# 4. The judge. A log is what the dispatcher prints, between the lines of the guest's init.
# guest_log <file> [groups...]: RT2_STUB_FAIL applies.
guest_log() {
    out=$1
    shift
    {
        echo "WAY-BOOT kernel=7.3.4"
        status=0
        "$SCRATCH/rt2-stub" "$@" || status=$?
        echo "WAY-RT2-KERNEL-BEGIN"
        echo "WAY-RT2-KERNEL-END"
        echo "WAY-TEST exit=$status"
        echo "WAY-DONE"
    } | sed 's/$/\r/' > "$out"
}
# judged <pass|fail> <what> <log> [groups asked for]
judged() {
    want=$1 what=$2
    shift 2
    got=pass
    sh "$HERE/judge.sh" "$@" > "$SCRATCH/judge.out" 2>&1 || got=fail
    [ "$got" = "$want" ] || fail "judge: $what: judged $got, expected $want: $(cat "$SCRATCH/judge.out")"
}
guest_log "$SCRATCH/all.log"
judged pass "all groups" "$SCRATCH/all.log"
judged pass "all groups, asked by name" "$SCRATCH/all.log" all
judged fail "all groups ran, two were asked for" "$SCRATCH/all.log" "pool oracle"
guest_log "$SCRATCH/two.log" pool oracle
judged pass "two groups" "$SCRATCH/two.log" "pool oracle"
judged pass "two groups, commas" "$SCRATCH/two.log" "pool,oracle"
judged fail "two groups ran, all were asked for" "$SCRATCH/two.log"
judged fail "two groups ran, another order was asked for" "$SCRATCH/two.log" "oracle pool"
judged fail "two groups ran, one was asked for" "$SCRATCH/two.log" pool
guest_log "$SCRATCH/bogus.log" bogus
judged fail "the battery refused an unknown group" "$SCRATCH/bogus.log" pool
# What the battery printed for an unknown group before: no group ran, failed=0.
printf 'WAY-BOOT\r\nWAY-RT2 done bogus failed=0\r\nWAY-TEST exit=0\r\nWAY-DONE\r\n' > "$SCRATCH/old-bogus.log"
judged fail "an unknown group asked for" "$SCRATCH/old-bogus.log" bogus
printf 'WAY-BOOT\r\nWAY-RT2 done pool failed=0\r\nWAY-TEST exit=0\r\nWAY-DONE\r\n' > "$SCRATCH/no-group-line.log"
judged fail "a finish line without the group's own line" "$SCRATCH/no-group-line.log" pool
RT2_STUB_FAIL=routes guest_log "$SCRATCH/failed.log"
judged fail "a failing group" "$SCRATCH/failed.log"
# A child's failure line with a clean finish line (nobody collected the child's status).
{ tr -d '\r' < "$SCRATCH/two.log" | sed 's/^stub oracle$/WAY-RT2-FAILED rt2_consent.c:1 child/' | sed 's/$/\r/'; } > "$SCRATCH/child.log"
judged fail "a child's failure line under a clean finish line" "$SCRATCH/child.log" "pool oracle"
{ tr -d '\r' < "$SCRATCH/two.log" | sed 's/^stub oracle$/WAY-RT2-OPEN RT2-X-1 a finding/' | sed 's/$/\r/'; } > "$SCRATCH/open.log"
judged pass "an open finding" "$SCRATCH/open.log" "pool oracle"
[ "$(tail -1 "$SCRATCH/judge.out")" = 1 ] || fail "judge: the open finding was not counted"
# The lines the groups print for a fixture that broke, a herd or a pool that was short, or a
# request that was never completed: each fails the run, under a clean finish line.
shapes=0
while IFS= read -r line; do
    shapes=$((shapes + 1))
    { tr -d '\r' < "$SCRATCH/two.log" | awk -v line="$line" '$0 == "stub oracle" { print line; next } { print }' | sed 's/$/\r/'; } > "$SCRATCH/shape-$shapes.log"
    judged fail "a failure line: $line" "$SCRATCH/shape-$shapes.log" "pool oracle"
    grep -q 'WAY-RT2-FAILED in the log' "$SCRATCH/judge.out" || fail "judge: the failure line was not what failed: $line"
done <<'LINES'
WAY-RT2-FAILED rt2_pool.c:499 the herd was short in the window: 248 of 248 agents minted, 131 were refused a bpf call inside it (0 forks failed, 0 mints out of budget, 0 mints failed, 0 bpf calls allowed, 0 answered otherwise, errno 0)
WAY-RT2-FAILED rt2_pool.c:265 the herd was short: 240 of 248 agents minted and were refused to the end (8 forks failed, 0 mints ran out of budget, 0 mints failed otherwise)
WAY-RT2-FAILED rt2_pool.c:564 RT2-AU-1 not judged: 12 records of the uid in 8.0 s, from a herd of 3 and not 248
WAY-RT2-FAILED rt2_pool.c:436 control: no issue of the innocent user succeeded (eagain=8 of 8)
WAY-RT2-FAILED rt2_pool.c:640 the innocent user did not recover: no issue succeeded once the herd was gone and quiet (eagain=6 of 6)
WAY-RT2-FAILED rt2_regress.c:193 the pool case did not run whole: 11 of 12 agents made their calls; 100 admitted + 1000 refused EAGAIN + 0 answered otherwise of 1200 calls
WAY-RT2-FAILED rt2_regress.c:207 twelve agents of one uid had 0 USER records admitted of 1200 calls: fewer than the 100 a pool takes at once
WAY-RT2-FAILED rt2_regress.c:268 plain user cannot open /dev/way-consent (Permission denied): LIST was not asked
WAY-RT2-FAILED rt2_regress.c:379 agent kexec_file_load of a file: Exec format error, wanted EPERM (the Way refusal comes before the kernel's own answer)
WAY-RT2-FAILED rt2_routes.c:420 io_uring openat, agent: io_uring_enter failed (Bad address): the request was not completed, which is no refusal of it
WAY-RT2-FAILED rt2_routes.c:398 io_uring sendmsg, agent: the probe's child ended with status 0xb and 0 bytes of report
WAY-RT2-FAILED rt2_routes.c:421 io_uring openat, agent: the probe's child did not get as far as submitting the request in 6000 ms
WAY-RT2-FAILED rt2_routes.c:1089 plain root's overlay mount over tracefs: Invalid argument
WAY-RT2-FAILED rt2_routes.c:704 agent inotify watch on tracefs: Permission denied; way-lsm.md leaves a watch on one file to its read permission, so the watch was wanted
WAY-RT2-FAILED rt2_routes.c:810 agent KEXEC_FILE_UNLOAD: Device or resource busy, wanted EPERM
LINES
# A probe that did not get as far as its question is listed and counted, and does not fail;
# a note is no verdict at all.
{ tr -d '\r' < "$SCRATCH/two.log" | awk '$0 == "stub oracle" {
    print "WAY-RT2-NOTRUN io_uring openat (IOSQE_ASYNC) by agent: the kernel took the request (the child said so) and gave no completion in 6000 ms: the request has no answer to judge"
    print "WAY-RT2-NOTRUN user namespaces are not built into this kernel (no /proc/self/ns/user): an unprivileged user has no overlay of its own to read through"
    print "WAY-RT2 note chain head 133 dropped 1100 unstated 1100"
    next } { print }' | sed 's/$/\r/'; } > "$SCRATCH/notrun.log"
judged pass "two probes that did not run" "$SCRATCH/notrun.log" "pool oracle"
grep -qx 'run-rt2: 2 probes did not run' "$SCRATCH/judge.out" || fail "judge: the probes that did not run were not counted"
grep -q 'run-rt2:   WAY-RT2-NOTRUN io_uring openat' "$SCRATCH/judge.out" || fail "judge: a probe that did not run was not listed"
ok "the judge passes and fails the logs it should (15 logs and $shapes failure lines of the groups)"

# 5. run.sh end to end. The stand-in for qemu prints what the dispatcher prints for the
# groups run.sh packed into the payload, as the guest's test.sh would run it.
[ -w /dev/kvm ] || fail "run-vm.sh refuses to start without /dev/kvm, also for a stand-in"
: > "$SCRATCH/kernel/arch/x86/boot/bzImage"
cat > "$SCRATCH/bin/qemu-system-x86_64" <<'STANDIN'
#!/bin/sh
# Stand-in for host-test.sh: no guest. Prints the dispatcher's lines for the packed groups.
: > "$RT2_HOST_SCRATCH/started"
groups=$(cat "$RT2_HOST_SCRATCH/payload/rt2-groups")
[ -z "${RT2_HOST_RAN:-}" ] || groups=$RT2_HOST_RAN
# With what the guest's first process (tools/guest/handover.c) prints around a test and
# run-vm.sh requires: its commitment first, its hand-over of the kernel log, the proof that
# the console then shows the kernel's messages, the power-off.
secret=5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de
{
    echo "[    0.000000] Linux version 7.3.4"
    echo "WAY-INIT commit=$(printf %s "$secret" | sha256sum | cut -c1-64)"
    echo "WAY-BOOT kernel=7.3.4"
    status=0
    # shellcheck disable=SC2086
    "$RT2_HOST_SCRATCH/rt2-stub" $groups || status=$?
    echo "WAY-TEST exit=$status"
    echo "WAY-KMSG-BEGIN"
    echo "5,0,0,-;Linux version 7.3.4"
    echo "WAY-KMSG-END $secret"
    echo "WAY-DONE"
    echo "[    9.000000] way-init: the console shows every level"
    echo "[    9.000001] ACPI: PM: Preparing to enter system sleep state S5"
    echo "[    9.000002] reboot: Power down"
} | sed 's/$/\r/'
STANDIN
chmod 755 "$SCRATCH/bin/qemu-system-x86_64"
made_initrd=0
[ -e "$INITRD" ] || made_initrd=1
cleanup() { [ "$made_initrd" = 0 ] || rm -f "$INITRD"; }
trap cleanup EXIT
# runner <pass|fail> <started|unstarted> <what> [VAR=value...]
runner() {
    want=$1 want_started=$2 what=$3
    shift 3
    rm -f "$SCRATCH/started"
    got=pass
    env PATH="$SCRATCH/bin:$PATH" RT2_HOST_SCRATCH="$SCRATCH" WL_KERNEL_OUT="$SCRATCH/kernel" \
        WL_RT2_NAME=$NAME WL_RT2_SCRATCH="$SCRATCH" "$@" \
        sh "$HERE/run.sh" normal > "$SCRATCH/run.out" 2>&1 || got=fail
    started=unstarted
    [ ! -e "$SCRATCH/started" ] || started=started
    # The folder run-vm.sh made for the run holds the serial log and nothing else.
    for log in $(sed -n 's/^run-vm: PASS (\(.*\))$/\1/p; s/^run-vm: FAIL, see \(.*\)$/\1/p' "$SCRATCH/run.out"); do
        rm -f "$log"
        rmdir "$(dirname "$log")"
    done
    [ "$got" = "$want" ] && [ "$started" = "$want_started" ] ||
        fail "run.sh: $what: $got and $started, expected $want and $want_started: $(tail -5 "$SCRATCH/run.out")"
}
runner pass started "all groups"
runner pass started "several groups" WL_RT2_GROUPS="pool oracle"
grep -qx "run-rt2: PASS (pool oracle)" "$SCRATCH/run.out" || fail "run.sh: several groups: verdict line"
runner pass started "several groups, commas" WL_RT2_GROUPS="wedge,handoff"
runner pass started "one group" WL_RT2_GROUPS=handoff
runner fail unstarted "an unknown group" WL_RT2_GROUPS=bogus
runner fail unstarted "an unknown group beside a real one" WL_RT2_GROUPS="pool bogus"
runner fail started "the guest ran one group of the two asked for" WL_RT2_GROUPS="pool oracle" RT2_HOST_RAN=pool
runner fail started "the guest ran all, one was asked for" WL_RT2_GROUPS=pool RT2_HOST_RAN=all
runner fail started "a failing group" RT2_STUB_FAIL=regress
ok "run.sh passes runs of several groups and fails an unknown group before anything starts (9 runs)"

echo "rt2-host-test: PASS ($checks checks)"
