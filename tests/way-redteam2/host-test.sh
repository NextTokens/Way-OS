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
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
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
    WL_RT2_OUTER=host WL_RT2_KERNEL=host sh "${RT2_JUDGE:-$HERE/judge.sh}" "$@" > "$SCRATCH/judge.out" 2>&1 || got=fail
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
{ tr -d '\r' < "$SCRATCH/two.log" | sed 's/^stub oracle$/WAY-RT2-OPEN RT2-X-1 [oracle] a finding/' | sed 's/$/\r/'; } > "$SCRATCH/open.log"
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
# A note is no verdict at all.
{ tr -d '\r' < "$SCRATCH/two.log" | awk '$0 == "stub oracle" {
    print "WAY-RT2 note [oracle] chain head 133 dropped 1100 unstated 1100"
    next } { print }' | sed 's/$/\r/'; } > "$SCRATCH/note.log"
judged pass "a note" "$SCRATCH/note.log" "pool oracle"
ok "the judge passes and fails the logs it should (15 logs and $shapes failure lines of the groups)"

# 4b. The one rule (tools/redteam-verdict.py with cases.toml). Each of the logs that must fail
# here passed the judge of main before the rule (RT2_JUDGE=<that judge> to see it).
rules=0
rule() { # <pass|fail> <what> <log> <groups> <profile> <line the judge must print>
    judged "$1" "$2" "$3" "$4" "$5"
    grep -q -e "$6" "$SCRATCH/judge.out" || fail "judge: $2: no line '$6': $(cat "$SCRATCH/judge.out")"
    rules=$((rules + 1))
}
# inject <from log> <to log> <line>: the line in place of the routes group's stub line.
inject() {
    { tr -d '\r' < "$1" | awk -v line="$3" '$0 == "stub routes" { print line; next } { print }' | sed 's/$/\r/'; } > "$2"
}
rule pass "a whole run" "$SCRATCH/all.log" all normal \
    'WAY-VERDICT way-redteam2/normal PASS cases=14 held=14 open=0 failed=0 not_applicable=0 not_run=0 not_covered=0 partly_not_applicable=0 partly_not_covered=0 outer=host kernel=host image=-'
# An unlisted not run: the io_uring request that stayed silent in every try.
tr -d '\r' < "$SCRATCH/all.log" | grep -v '^WAY-RT2 ok \[routes/io_uring-open\]' | sed 's/$/\r/' > "$SCRATCH/rule-base.log"
inject "$SCRATCH/rule-base.log" "$SCRATCH/rule-notrun.log" \
    'WAY-RT2-NOTRUN [routes/io_uring-open] io_uring openat (IOSQE_ASYNC) by agent: the kernel took the request (the child said so) and gave no completion in 6000 ms, in each of 3 tries: the request has no answer to judge'
rule fail "an unlisted not run" "$SCRATCH/rule-notrun.log" all normal 'NOT RUN routes/io_uring-open: io_uring openat'
# A required case that printed nothing.
rule fail "a required case missing" "$SCRATCH/rule-base.log" all normal 'NOT RUN routes/io_uring-open: printed nothing'
# A not applicable where the list names it, counted apart; and on a profile it does not name.
tr -d '\r' < "$SCRATCH/all.log" | grep -v '^WAY-RT2 ok \[routes/userns-overlay\]' | sed 's/$/\r/' > "$SCRATCH/rule-base2.log"
inject "$SCRATCH/rule-base2.log" "$SCRATCH/rule-na.log" \
    'WAY-RT2-NOTRUN [routes/userns-overlay] user namespaces are not built into this kernel (no /proc/self/ns/user): an unprivileged user has no overlay of its own to read through'
rule pass "not applicable where the list names it" "$SCRATCH/rule-na.log" all normal \
    'PASS cases=14 held=13 .* not_applicable=1(routes/userns-overlay) '
rule fail "not applicable on a profile the list does not name" "$SCRATCH/rule-na.log" all instance \
    'NOT RUN routes/userns-overlay: user namespaces are not built'
inject "$SCRATCH/rule-base2.log" "$SCRATCH/rule-natext.log" \
    'WAY-RT2-NOTRUN [routes/userns-overlay] the user itself cannot open the tracefs file through its own overlay (Permission denied): what its agent is answered there says nothing about the Way refusal'
rule fail "another reason than the listed one" "$SCRATCH/rule-natext.log" all normal 'NOT RUN routes/userns-overlay: the user itself'
# A probe out of the claims is counted apart; one that gives a verdict makes the list stale.
inject "$SCRATCH/all.log" "$SCRATCH/rule-nc.log" \
    'WAY-RT2-NOTRUN [routes/handle] open by handle into tracefs: name_to_handle_at answers Operation not supported there, so there is no handle to open by'
rule pass "a probe out of the claims" "$SCRATCH/rule-nc.log" all normal 'not_covered=1(routes/handle)'
inject "$SCRATCH/all.log" "$SCRATCH/rule-ncok.log" 'WAY-RT2 ok [routes/handle] plain root opens by handle'
rule fail "a probe out of the claims that gave a verdict" "$SCRATCH/rule-ncok.log" all normal 'listed NOT COVERED but gave a verdict'
# An untagged not run (a line of the old shape) has no case: NOT RUN.
inject "$SCRATCH/all.log" "$SCRATCH/rule-untagged.log" 'WAY-RT2-NOTRUN user namespaces are not built into this kernel'
rule fail "an untagged not run" "$SCRATCH/rule-untagged.log" all normal 'NOT RUN (untagged)'
# A run of two groups requires the cases of those groups only.
rule pass "two groups" "$SCRATCH/two.log" "pool oracle" normal 'PASS cases=2 held=2 '
# Bad lists are refused.
python3 - "$HERE/cases.toml" "$SCRATCH" <<'PY'
import sys
src = open(sys.argv[1]).read()
open(sys.argv[2] + '/both.toml', 'w').write(src + '\n[[not_covered]]\ncase = "routes/userns-overlay"\nreason = "both"\n')
open(sys.argv[2] + '/required.toml', 'w').write(src + '\n[[not_covered]]\ncase = "routes/inotify"\nreason = "required"\n')
open(sys.argv[2] + '/everywhere.toml', 'w').write(src + '\n[[not_applicable]]\ncase = "pool"\nprofiles = ["normal", "debug", "instance"]\nreason = "everywhere"\n')
PY
for bad in both required everywhere; do
    st=0
    python3 "$WL/tools/redteam-verdict.py" --cases "$SCRATCH/$bad.toml" --profile normal \
        --outer host --kernel host "$SCRATCH/all.log" > "$SCRATCH/list.out" 2>&1 || st=$?
    [ "$st" = 2 ] && grep -q 'the list is refused' "$SCRATCH/list.out" ||
        fail "the list $bad was not refused ($st): $(cat "$SCRATCH/list.out")"
    rules=$((rules + 1))
done
ok "the one rule: an unlisted not run, a missing case, not applicable on another profile or for another reason, an untagged not run and a stale not-covered entry fail; a listed not applicable and a case out of the claims pass, counted apart; three bad lists are refused ($rules checks)"

# 4c. The io_uring retry (guest/rt2_retry.h): a completion, a fixture failure or a kernel
# without io_uring is final; only a silence is tried again.
cat > "$SCRATCH/retry-test.c" <<'C'
#include "rt2_retry.h"
int main(void)
{
	int bad = 0;
	bad |= rt2_next(0, 1, 1, 3) != RT2_JUDGE;
	bad |= rt2_next(1, 0, 1, 3) != RT2_JUDGE;
	bad |= rt2_next(0, 0, 1, 3) != RT2_AGAIN;
	bad |= rt2_next(0, 0, 3, 3) != RT2_NOTRUN;
	return bad;
}
C
gcc -Wall -Wextra -Werror -I "$HERE/guest" -o "$SCRATCH/retry-test" "$SCRATCH/retry-test.c" && "$SCRATCH/retry-test" ||
    fail "rt2_retry.h: an attempt that decided something can be tried again"
# The caller's loop (uring_supervised): a request, then rt2_next; again only on a silence. A
# completion (whatever its result: the verdict is the caller's) ends the loop at once.
cat > "$SCRATCH/retry-loop.c" <<'C'
#include "rt2_retry.h"
enum end { SILENT, COMPLETED };
static int loop(const enum end *script)
{
	int i;

	for (i = 1;; i++)
		if (rt2_next(script[i - 1] != SILENT, 0, i, 3) != RT2_AGAIN)
			return i;
}
int main(void)
{
	static const enum end broken_first[3] = { COMPLETED, COMPLETED, COMPLETED };
	static const enum end silent_first[3] = { SILENT, COMPLETED, COMPLETED };
	static const enum end silent[3] = { SILENT, SILENT, SILENT };
	return loop(broken_first) != 1 || loop(silent_first) != 2 || loop(silent) != 3;
}
C
gcc -Wall -Wextra -Werror -I "$HERE/guest" -o "$SCRATCH/retry-loop" "$SCRATCH/retry-loop.c" && "$SCRATCH/retry-loop" ||
    fail "rt2_retry.h in the caller's loop: a completed request was made again"
[ "$(grep -c -F 'rt2_next(end != URING_SILENT, 0, i, URING_TRIES) != RT2_AGAIN' "$HERE/guest/rt2_routes.c")" = 1 ] &&
    [ "$(grep -c 'rt2_next(' "$HERE/guest/rt2_routes.c")" = 1 ] ||
    fail "rt2_routes.c no longer decides the io_uring retry by rt2_retry.h at its one site"
# The instance profile's boot name is fixed: another one is refused before anything is built.
# Each case names a kernel tree that does not exist: a run.sh without the refusal stops at its
# build, never at a guest.
st=0
WL_KERNEL_SRC="$SCRATCH/no-kernel" WL_KERNEL_OUT= WL_RT2_VARIANT=instance WL_RT2_NAME=way-redteam2-other \
    sh "$HERE/run.sh" normal > "$SCRATCH/name.out" 2>&1 || st=$?
[ "$st" = 2 ] && grep -q 'WL_RT2_NAME=way-redteam2-other is refused' "$SCRATCH/name.out" ||
    fail "run.sh let WL_RT2_NAME rename the instance profile's boot ($st): $(cat "$SCRATCH/name.out")"
# ... nor may another profile's boot take the instance profile's name (and its allow-list scope).
for mode in normal debug; do
    st=0
    WL_KERNEL_SRC="$SCRATCH/no-kernel" WL_KERNEL_OUT= WL_RT2_NAME=way-redteam2-instance \
        sh "$HERE/run.sh" "$mode" > "$SCRATCH/name.out" 2>&1 || st=$?
    [ "$st" = 2 ] && grep -q "WL_RT2_NAME=way-redteam2-instance is refused for the $mode profile" "$SCRATCH/name.out" ||
        fail "run.sh let the $mode profile's boot take the instance profile's name ($st): $(cat "$SCRATCH/name.out")"
done
# ... with the profile left to its default (no argument): the same refusal, not a shell error.
st=0
WL_KERNEL_SRC="$SCRATCH/no-kernel" WL_KERNEL_OUT= WL_RT2_NAME=way-redteam2-instance \
    sh "$HERE/run.sh" > "$SCRATCH/name.out" 2>&1 || st=$?
[ "$st" = 2 ] && grep -q 'WL_RT2_NAME=way-redteam2-instance is refused for the normal profile' "$SCRATCH/name.out" ||
    fail "run.sh without a profile did not refuse the instance profile's name ($st): $(cat "$SCRATCH/name.out")"
ok "the io_uring retry never replaces a completed request (rt2_retry.h)"

# 5. run.sh end to end. The stand-in for qemu prints what the dispatcher prints for the
# groups run.sh packed into the payload, as the guest's test.sh would run it.
[ -w /dev/kvm ] || fail "run-vm.sh refuses to start without /dev/kvm, also for a stand-in"
: > "$SCRATCH/kernel/arch/x86/boot/bzImage"
# The stand-in kernel, shaped as a guest build booted from the pinned image's own kernel, so the
# runners take it (tools/kernel-guest-verify.sh --boot) and this test judges only the judges.
WL="$WL" sh "$WL/tests/way-tools/standin-kernel.sh" "$SCRATCH/kernel"
cat > "$SCRATCH/bin/qemu-system-x86_64" <<'STANDIN'
#!/bin/sh
# Stand-in for host-test.sh: no guest. Prints the dispatcher's lines for the packed groups.
: > "$RT2_HOST_SCRATCH/started"
groups=$(cat "$RT2_HOST_SCRATCH/payload/rt2-groups")
[ -z "${RT2_HOST_RAN:-}" ] || groups=$RT2_HOST_RAN
# With what the guest's first process (tools/guest/handover.c) prints around a test and
# run-vm.sh requires: its commitment first, its hand-over of the kernel log, whose end line
# carries the test's exit status, the power-off.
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
    echo "WAY-DONE"
    echo "WAY-KMSG-END $secret last=0 status=$status tail=console"
    echo "[    9.000001] WAY-HANDOVER console open $(printf %s "$secret" | sha256sum | cut -c1-16)"
    echo "[    9.000002] reboot: Power down"
} | sed 's/$/\r/'
STANDIN
chmod 755 "$SCRATCH/bin/qemu-system-x86_64"
made_initrd=0
[ -e "$INITRD" ] || made_initrd=1
cleanup() { [ "$made_initrd" = 0 ] || rm -f "$INITRD"; }
trap cleanup EXIT
# How run-vm.sh is read (tools/run-reasons.sh, tools/run-vm-verdict.sh): its status, its own
# last line, which run.sh keeps in $SCRATCH/$NAME.log, and its record of reasons; with them,
# stand-ins for a console copy that fails, early or late, which no negative case may take for
# its own failure.
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
run_vm_failing_copies "$SCRATCH/copies"
RT2_HOST_PATH=""
# Each run's record of reasons, named here (it reaches run-vm.sh through run.sh's environment).
WL_VM_RECORD=$SCRATCH/record
export WL_VM_RECORD
# runner_got <pass|fail> <started|unstarted> <what> <expected> [VAR=value...]: the run's result in
# $got and $started. <expected>: the line run.sh gives its verdict with, or why it refused (its
# own text: the lines it printed after run-vm.sh's verdict line, where nothing of the guest's
# stands, or before any run); or, for a run that run-vm.sh itself fails, "codes:" and the codes
# of its record, exactly (run_vm_failed_for). A run that passes, or that run.sh fails, has
# run-vm.sh's PASS as its last line and an empty record; one that did not start has no output
# of run-vm.sh. A failing status alone is not a failure as expected.
runner_got() {
    want=$1 want_started=$2 what=$3 expected=$4
    shift 4
    own=$SCRATCH/$NAME.log
    rm -f "$SCRATCH/started" "$own" "$WL_VM_RECORD"
    got=pass
    status=0
    env PATH="${RT2_HOST_PATH:+$RT2_HOST_PATH:}$SCRATCH/bin:$PATH" RT2_HOST_SCRATCH="$SCRATCH" WL_KERNEL_OUT="$SCRATCH/kernel" \
        WL_RT2_NAME=$NAME WL_RT2_SCRATCH="$SCRATCH" "$@" \
        sh "$HERE/run.sh" normal > "$SCRATCH/run.out" 2>&1 || status=$?
    [ "$status" -eq 0 ] || got=fail
    started=unstarted
    [ ! -e "$SCRATCH/started" ] || started=started
    log="" rt2_codes=""
    case $started/$expected in
    unstarted/*)
        [ ! -e "$own" ] || got="$got, with an output of run-vm.sh"
        grep -q -x -F -e "$expected" "$SCRATCH/run.out" || got="$got, without the line '$expected'" ;;
    started/codes:*)
        # shellcheck disable=SC2086  # the codes are words
        run_vm_failed_for "$own" "$status" ${expected#codes:} || got="$got, not as expected: $run_vm_why"
        log=$(run_vm_log "$own" "$status") || log="" ;;
    *)
        if ! log=$(run_vm_log "$own" 0); then
            got="$got, without run-vm.sh's PASS as its last line"
            log=$(run_vm_log "$own" 1) || log=""
        elif [ ! -f "$WL_VM_RECORD" ] || [ -s "$WL_VM_RECORD" ]; then
            got="$got, without run-vm.sh's empty record"
        fi
        said=$(awk -v verdict="$(sed -n '$p' "$own")" '
            $0 == verdict { n = 0; next }
            /^run-rt2: / { keep[++n] = $0 }
            END { for (i = 1; i <= n; i++) print keep[i] }' "$SCRATCH/run.out")
        case $said in "$expected"*) ;; *) got="$got, run.sh's own line is not '$expected': $said" ;; esac ;;
    esac
    # The folder run-vm.sh made for the run holds the serial log and its record, nothing else.
    if [ -n "$log" ]; then
        rt2_codes=$(reasons_codes "$WL_VM_RECORD" | tr '\n' ' ') || rt2_codes="(unreadable)"
        rm -f "$log" "${log%/*}/reasons"
        rmdir "${log%/*}"
    fi
}
runner() {
    runner_got "$@"
    [ "$got" = "$want" ] && [ "$started" = "$want_started" ] ||
        fail "run.sh: $what: $got and $started, expected $want and $want_started: $(tail -5 "$SCRATCH/run.out")"
}
runner pass started "all groups" "run-rt2: PASS (all)"
runner pass started "several groups" "run-rt2: PASS (pool oracle)" WL_RT2_GROUPS="pool oracle"
grep -qx "run-rt2: PASS (pool oracle)" "$SCRATCH/run.out" || fail "run.sh: several groups: verdict line"
runner pass started "several groups, commas" "run-rt2: PASS (wedge handoff)" WL_RT2_GROUPS="wedge,handoff"
runner pass started "one group" "run-rt2: PASS (handoff)" WL_RT2_GROUPS=handoff
runner fail unstarted "an unknown group" "rt2: unknown group 'bogus' (all, or any of: pool oracle wedge handoff routes regress)" WL_RT2_GROUPS=bogus
runner fail unstarted "an unknown group beside a real one" "rt2: unknown group 'bogus' (all, or any of: pool oracle wedge handoff routes regress)" WL_RT2_GROUPS="pool bogus"
runner fail started "the guest ran one group of the two asked for" "run-rt2: FAIL (group oracle did not run to its end; " \
    WL_RT2_GROUPS="pool oracle" RT2_HOST_RAN=pool
runner fail started "the guest ran all, one was asked for" "run-rt2: FAIL (the battery did not finish the groups asked for (pool); " \
    WL_RT2_GROUPS=pool RT2_HOST_RAN=all
runner fail started "a failing group" "codes:judge.log.marker judge.test-status" RT2_STUB_FAIL=regress
# Both kinds of negative case again, their console copy failed early and late: each run fails,
# not as the case expects (the late one after the expected marker was copied).
for copy in early late; do
    RT2_HOST_PATH=$SCRATCH/copies/$copy
    for kind in judge runner; do
        case $kind in
        judge) runner_got fail started "the guest ran one group of the two asked for" "run-rt2: FAIL (group oracle did not run to its end; " \
            WL_RT2_GROUPS="pool oracle" RT2_HOST_RAN=pool ;;
        runner) runner_got fail started "a failing group" "codes:judge.log.marker judge.test-status" RT2_STUB_FAIL=regress ;;
        esac
        [ "$got" != fail ] || fail "run.sh: $what: a console copy that failed $copy was taken for the case's own failure"
        case " $rt2_codes " in *" copy "*) ;; *) fail "run.sh: $what: a console copy that failed $copy is not in run-vm.sh's record: $rt2_codes" ;; esac
    done
done
RT2_HOST_PATH=""
ok "run.sh passes runs of several groups and fails an unknown group before anything starts, each for its reason (9 runs; a console copy that failed early or late is no expected failure)"

echo "rt2-host-test: PASS ($checks checks)"
