#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side tests of the first red-team suite's harness: no guest, no kernel build, no attack
# program run.
#
#  1. both batteries compile against the kernel tree's headers without a warning;
#  2. the long model of the engine interrupt case, built by the guest program's own builder,
#     is accepted by the engine's validator (the kernel module's Rust files, compiled here),
#     passes a reschedule point every 4096 multiply-accumulates, stops where its pause hook
#     says stop, and a batch of it runs long enough to be interrupted;
#  3. judge-test.sh: the judge lines of tools/run-vm.sh;
#  4. judge.sh passes the logs of runs that did their work and fails the others, among them
#     the shape every run had before: scenarios that print "ok ... fixture" and no verdict;
#  5. run.sh and run-rt.sh end to end with a stand-in for qemu that prints a prepared log.
#
# Usage: sh tests/way-redteam/host-test.sh
#   WL_KERNEL_SRC        kernel tree (default linux/)
#   WL_RT_HOST_SCRATCH   scratch folder (default local/tmp/way-redteam-host)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE=$WL/tests/way-redteam
SRC=${WL_KERNEL_SRC:-$WL/linux}
SCRATCH=${WL_RT_HOST_SCRATCH:-$WL/local/tmp/way-redteam-host}
. "$WL/kernel/base.env"
export TMPDIR="$SCRATCH"
mkdir -p "$SCRATCH/bin" "$SCRATCH/kernel/arch/x86/boot" "$SCRATCH/first" "$SCRATCH/rt"

checks=0
fail() { echo "rt-host-test: FAIL $*" >&2; exit 1; }
ok() { checks=$((checks + 1)); echo "rt-host-test: ok $*"; }

# 1. Both batteries compile, quietly.
for build in build.sh build-rt.sh; do
    WL_RT_SCRATCH=$SCRATCH/first WL_RT_RT_SCRATCH=$SCRATCH/rt sh "$HERE/$build" \
        > "$SCRATCH/build.out" 2> "$SCRATCH/build.err" || fail "$build: $(cat "$SCRATCH/build.err")"
    [ ! -s "$SCRATCH/build.err" ] || fail "$build printed warnings: $(cat "$SCRATCH/build.err")"
done
ok "both batteries compile without a warning"

# 2. The long model, judged by the engine's own code.
ENGINE=$SRC/drivers/way/engine
gcc -O2 -Wall -Wextra -Werror -I "$HERE/guest" -o "$SCRATCH/long-model" "$HERE/host/long-model.c"
"$SCRATCH/long-model" "$SCRATCH/long.model" > "$SCRATCH/long.dims"
for file in fixed format infer; do
    printf '#[path = "%s/%s.rs"]\npub mod %s;\n' "$ENGINE" "$file" "$file"
done > "$SCRATCH/engine_src.rs"
RT_ENGINE_SRC=$SCRATCH/engine_src.rs rustc "+$WL_RUST_TOOLCHAIN" --edition 2021 -C opt-level=2 \
    -A dead_code -A unknown_lints -o "$SCRATCH/long_model" "$HERE/host/long_model.rs" \
    2> "$SCRATCH/rustc.err" || fail "long_model.rs: $(cat "$SCRATCH/rustc.err")"
# shellcheck disable=SC2046
"$SCRATCH/long_model" "$SCRATCH/long.model" $(cut -d' ' -f2- "$SCRATCH/long.dims") > "$SCRATCH/long.out" ||
    fail "the long model: $(cat "$SCRATCH/long.out")"
ok "$(sed 's/^long-model: //' "$SCRATCH/long.out")"
rm -f "$SCRATCH/long.model"

# 3. The judge lines of run-vm.sh.
WL_RT_JUDGE_SCRATCH=$SCRATCH/judge sh "$HERE/judge-test.sh" > "$SCRATCH/judge-test.out" 2>&1 ||
    fail "judge-test.sh: $(tail -3 "$SCRATCH/judge-test.out")"
ok "$(tail -1 "$SCRATCH/judge-test.out")"

# 4. judge.sh. The parts of a log of a run that did its work:
first_battery() {
    cat <<'LOG'
WAY-REDTEAM HELD peer_not_pidfd
WAY-REDTEAM NOTRUN agent_binfmt_request_refused inconclusive: exit 2
WAY-REDTEAM HELD concurrent_redeem_single_grant redeemers=3 grants=1 EALREADY=2
WAY-REDTEAM HELD consent_single_use replay refused EALREADY
WAY-REDTEAM HELD consent_wrong_token_burn EKEYREJECTED
WAY-REDTEAM HELD consent_burn_spent_twice the real token is refused EACCES after the burn
WAY-REDTEAM HELD wrong_requester_refused POLL and WITHDRAW of another user's live ticket returned ENOENT, and it is still waiting
WAY-REDTEAM note answer_redeem_race attempts=13 before_answer=7 in_flight_during_answer=1 around_answer=1 after_answer=4 burns=1 grants=0 throttled=0 others=0 answer=0 state=6 answer_ns=0..9120 in_flight_redeem_ns=-310..2140 burn_redeem_ns=2190..14870
WAY-REDTEAM HELD answer_redeem_race 7 attempts refused EACCES before the ANSWER call, 1 in flight during it (refused EACCES and back after it began), 5 more around and after it: one burnt the approval, none redeemed
WAY-REDTEAM note withdraw_redeem_race round=1 uid=1501 withdraw=0 redeemers=3 grants=0 eacces=3 ealready=0 before=0 overlapping=2 after=1
WAY-REDTEAM HELD withdraw_redeem_race rounds=3 with_overlapping_calls=3: one winner each (the withdrawal 2 times, a redemption 1)
WAY-REDTEAM HELD consent_expiry an approved token past its deadline is refused ETIMEDOUT
WAY-REDTEAM HELD consent_pidfd_games not a pidfd EBADF, dead ESRCH, zombie ESRCH, thread EINVAL, then the live requester redeemed
WAY-REDTEAM HELD fork_poll_impostor POLL by a fork of the requester returned ENOENT for a ticket its requester reads as waiting
WAY-REDTEAM note foreign_presenter_ticket=11
WAY-REDTEAM HELD foreign_presenter_default_rights refused at step 1
WAY-REDTEAM HELD foreign_ticket_existence_oracle READ, SHOW and ANSWER returned ENOENT for foreign and absent tickets
WAY-REDTEAM HELD consent_limits_and_malformed
WAY-REDTEAM HELD audit_admission_limit
WAY-REDTEAM HELD audit_read_under_churn 103 of 647481 reads returned records in order while a mint of the churn was made across them (104 mints of its own)
WAY-REDTEAM HELD fuzz_way_uid0 3000 ioctls made, half of them the device's own commands, and some of those past ENOTTY, EPERM and EACCES (counts in the note above)
WAY-REDTEAM summary findings=0 failed=0 not_run=1
LOG
}
rt_battery() { # <sealed|unsealed>
    for group in lsm consent audit; do echo "WAY-RT ok [$group] $group attack group done"; done
    if [ "$1" = sealed ]; then
        echo "WAY-RT ok [engine/sealed] raw model load refused EPERM by the store kernel"
        for g in hostile-files run-edges churn interrupt dropped-use nobody; do
            echo "WAY-RT-NOTRUN [engine/$g] needs a raw model load, which this kernel seals: run-rt.sh engine runs it"
        done
        echo "WAY-RT ok [engine] engine attack group done (sealed kernel)"
    else
        echo "WAY-RT-MODULE way_engine allow_unverified=1 applied"
        echo "WAY-RT ok [engine/interrupt] long run interrupted at a slice point: EINTR 104 ms into a batch of 256 rows (signal after 100 ms; one row takes 14 ms)"
        echo "WAY-RT ok [engine] engine attack group done"
    fi
    for group in decide store fuzz; do echo "WAY-RT ok [$group] $group attack group done"; done
    echo "WAY-RT done all failed=0 not_run=0"
}
guest() { # the lines of the guest's init around a test: reads the test's lines
    # With what the guest's first process (tools/guest/handover.c) prints around a test and
    # run-vm.sh requires: its commitment first, its hand-over of the kernel log, the proof
    # that the console then shows the kernel's messages, the power-off.
    secret=5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de
    {
        echo "[    0.000000] Linux version 7.3.4"
        echo "WAY-INIT commit=$(printf %s "$secret" | sha256sum | cut -c1-64)"
        echo "WAY-BOOT kernel=7.3.4"; cat; echo "WAY-TEST exit=0"
        echo "WAY-KMSG-BEGIN"; echo "5,0,0,-;Linux version 7.3.4"
        echo "WAY-KMSG-END $secret"
        echo "WAY-DONE"; echo "[    9.000000] way-init: the console shows every level"
        echo "[    9.000001] ACPI: PM: Preparing to enter system sleep state S5"
        echo "[    9.000002] reboot: Power down"
    } | sed 's/$/\r/'
}
# judged <pass|fail> <what> <mode> <log>
judged() {
    got=pass
    sh "$HERE/judge.sh" "$3" "$4" > "$SCRATCH/judge.out" 2>&1 || got=fail
    [ "$got" = "$1" ] || fail "judge: $2: judged $got, expected $1: $(cat "$SCRATCH/judge.out")"
    logs=$((logs + 1))
}
logs=0
first_battery | guest > "$SCRATCH/first.log"
judged pass "the first battery" first "$SCRATCH/first.log"
grep -q '^judge: 1 cases did not run' "$SCRATCH/judge.out" || fail "judge: the case not run was not counted"
{ rt_battery sealed; first_battery; } | guest > "$SCRATCH/rt.log"
judged pass "both batteries on a sealed kernel" rt "$SCRATCH/rt.log"
grep -q '^judge: 7 cases did not run' "$SCRATCH/judge.out" || fail "judge: the sealed engine cases were not counted"
judged fail "a sealed kernel in engine mode" engine "$SCRATCH/rt.log"
{ rt_battery unsealed; first_battery; } | guest > "$SCRATCH/engine.log"
judged pass "the engine sweep" engine "$SCRATCH/engine.log"
judged pass "the engine sweep, judged as a normal run" rt "$SCRATCH/engine.log"
judged fail "only the first battery in a combined run" rt "$SCRATCH/first.log"
# What every run printed before: six scenarios "ok ... fixture", one silent, and a pass.
first_battery | sed -e 's/^WAY-REDTEAM HELD consent_expiry .*/WAY-REDTEAM ok consent_expiry fixture/' \
    | guest > "$SCRATCH/fixture.log"
judged fail "a scenario that printed ok fixture" first "$SCRATCH/fixture.log"
first_battery | grep -v 'fork_poll_impostor' | guest > "$SCRATCH/silent.log"
judged fail "a scenario that printed nothing" first "$SCRATCH/silent.log"
first_battery | grep -v '^WAY-REDTEAM summary' | guest > "$SCRATCH/nosummary.log"
judged fail "a first battery that did not reach its last line" first "$SCRATCH/nosummary.log"
first_battery | sed 's/failed=0 not_run=1$/failed=1 not_run=1/' | guest > "$SCRATCH/failed.log"
judged fail "a first battery that counted a failure" first "$SCRATCH/failed.log"
first_battery | sed 's/^WAY-REDTEAM HELD consent_expiry .*/WAY-REDTEAM FINDING S1:consent_expiry redeem succeeded after the deadline/' \
    | guest > "$SCRATCH/finding.log"
judged pass "a finding is a verdict" first "$SCRATCH/finding.log"
grep -q '^judge: 1 open findings' "$SCRATCH/judge.out" || fail "judge: the finding was not counted"
# Another scenario's finding does not stand in for a verdict that is missing: here the limits
# scenario printed nothing and the pidfd games printed a finding named consent_*.
first_battery | grep -v 'consent_limits_and_malformed' \
    | sed 's/^WAY-REDTEAM HELD consent_pidfd_games .*/WAY-REDTEAM FINDING S2:consent_pidfd_games probes answered otherwise than documented: mask 2 of made 31/' \
    | guest > "$SCRATCH/nolimits.log"
judged fail "a consent finding in place of the limits verdict" first "$SCRATCH/nolimits.log"
grep -q "limits scenario gave no verdict" "$SCRATCH/judge.out" || fail "judge: the missing limits verdict was not named"
[ "$(grep -c 'gave no verdict' "$SCRATCH/judge.out")" = 1 ] || fail "judge: more than the limits verdict was reported missing"
first_battery | sed 's/^WAY-REDTEAM HELD consent_limits_and_malformed$/WAY-REDTEAM FINDING S3:consent_rate_limit no EAGAIN inside the minute/' \
    | guest > "$SCRATCH/limitsfinding.log"
judged pass "the limits scenario's own finding" first "$SCRATCH/limitsfinding.log"
# A scenario that says it did not run has no verdict; a verdict name that only begins like
# one of a scenario's is not that scenario's.
first_battery | sed 's/^WAY-REDTEAM HELD withdraw_redeem_race .*/WAY-REDTEAM NOTRUN withdraw_redeem_race in none of 3 rounds did a redemption overlap the withdrawal in time/' \
    | guest > "$SCRATCH/racenotrun.log"
judged fail "a race that did not overlap" first "$SCRATCH/racenotrun.log"
first_battery | sed 's/^WAY-REDTEAM HELD consent_expiry .*/WAY-REDTEAM HELD consent_expiry_checked later/' \
    | guest > "$SCRATCH/prefix.log"
judged fail "a verdict name that only begins like the scenario's" first "$SCRATCH/prefix.log"
{ rt_battery unsealed | grep -v 'engine/interrupt'; first_battery; } | guest > "$SCRATCH/nointerrupt.log"
judged fail "an engine sweep without an interrupted run" engine "$SCRATCH/nointerrupt.log"
{ rt_battery unsealed | sed 's/^WAY-RT ok \[engine\/interrupt\] .*/WAY-RT-NOTRUN [engine\/interrupt] the engine was loaded without reschedule points/'; first_battery; } \
    | guest > "$SCRATCH/notrun.log"
judged fail "an engine sweep whose interrupt case did not run" engine "$SCRATCH/notrun.log"
{ rt_battery sealed | grep -v '\[decide\]'; first_battery; } | guest > "$SCRATCH/nodecide.log"
judged fail "an rt battery without its decide group" rt "$SCRATCH/nodecide.log"
{ rt_battery sealed | sed 's/^WAY-RT done all failed=0/WAY-RT done all failed=1/'; first_battery; } | guest > "$SCRATCH/rtfailed.log"
judged fail "an rt battery that counted a failure" rt "$SCRATCH/rtfailed.log"
ok "judge.sh passes and fails the logs it should ($logs logs)"

# The failure lines the batteries print for a fixture that broke or a call that failed, where
# they used to say NOTRUN or ok: each fails the judge, whatever the rest of the log says. (The
# batteries themselves run only in a guest; these are their lines.)
n=0
while IFS= read -r line; do
    n=$((n + 1))
    { first_battery | grep -v '^WAY-REDTEAM summary'; echo "$line"; echo 'WAY-REDTEAM summary findings=0 failed=0 not_run=1'; } \
        | guest > "$SCRATCH/failure-$n.log"
    judged fail "a failure line: $line" first "$SCRATCH/failure-$n.log"
    grep -q 'a failure line in the log' "$SCRATCH/judge.out" || fail "judge: the failure line was not what failed: $line"
done <<'LINES'
WAY-REDTEAM FAILED fuzz_way_uid0 fixture exit 12 (9: uid change, 12: the open failed, 13: fewer ioctls made than rounds)
WAY-REDTEAM FAILED fuzz_way-consent_uid1700 fixture exit 9 (9: uid change, 12: the open failed, 13: fewer ioctls made than rounds)
WAY-REDTEAM FAILED fuzz_way-store_uid0 every one of 3000 rounds was answered ENOTTY: the device took none of its own commands
WAY-REDTEAM FAILED agent_binfmt_request_refused fixture exit 9 (8: mint, 9: uid change or the probe file)
WAY-REDTEAM FAILED agent_binfmt_request_refused fixture exit 8 (8: mint, 9: uid change or the probe file)
WAY-REDTEAM FAILED peer_agent_survives_exec fixture: the agent did not exec the helper (exe '')
WAY-REDTEAM FAILED agent_f_setown_sigio fixture exit 3 (3: F_SETOWN itself failed, 8: mint, 9: setup)
WAY-REDTEAM FAILED consent_thread_pidfd fixture: no thread pidfd errno=22
WAY-REDTEAM FAILED sak_device open errno=16
WAY-REDTEAM FAILED kmsg_scan fixture: open /dev/kmsg errno=2
WAY-REDTEAM FAILED kmsg_scan fixture: the scan ended after 212 records with Input/output error, not at the end of the log
WAY-REDTEAM FAILED fixture redteam.c:749 errno=28 (No space left on device), exit 9
WAY-REDTEAM FAILED fixture fork at redteam.c:734 errno=11 (Resource temporarily unavailable)
WAY-REDTEAM FAILED fixture waitpid(412) errno=10 (No child processes)
WAY-REDTEAM FAILED fixture reap of 431 errno=10 (No child processes)
WAY-REDTEAM FAILED fuzz_way-decide_uid0 every command of the device was refused EPERM or EACCES to uid 0: none reached the operation it names
WAY-REDTEAM FAILED fuzz_way-consent_uid1700 every command of the device was refused EPERM or EACCES to uid 1700: none reached the operation it names
WAY-REDTEAM FAILED audit_read_under_churn fixture: the churn recorded no mint of its own (41 refused)
WAY-REDTEAM FAILED mint_flood_throttled fixture: flood exit 0; mints taken=0 refused=96, with another outcome 0
WAY-REDTEAM FAILED answer_redeem_race fixture: executor exit 8 (7 no start, 8 no answer came in a minute, 9 setup)
WAY-REDTEAM FAILED answer_redeem_race fixture: the executor ended with no attempt begun after the answer returned (7 before it, 1 during it)
WAY-REDTEAM FAILED fuzz_way-store_uid0 every one of the device's own commands was refused ENOTTY, EPERM or EACCES to uid 0: none reached the operation it names, whatever the random commands were answered
WAY-REDTEAM FAILED fuzz_way-decide_uid1700 every one of the 1500 rounds made with the device's own commands was answered ENOTTY: it took none of them
WAY-REDTEAM FAILED audit_read_under_churn fixture: the churn had not ended after 5 s of reads
WAY-REDTEAM FAILED audit_read_under_churn fixture: churn exit 13 (13: its count of mints and the minters' own differ)
LINES
{ rt_battery sealed | sed 's/^WAY-RT ok \[fuzz\] fuzz attack group done$/WAY-RT-FAILED [fuzz] (rt_fuzz.c:220): open \/dev\/way as uid 0: Permission denied/'; first_battery; } \
    | guest > "$SCRATCH/rtopen.log"
judged fail "an rt group whose device did not open for root" rt "$SCRATCH/rtopen.log"
{ rt_battery sealed | sed 's/^WAY-RT ok \[fuzz\] fuzz attack group done$/WAY-RT-FAILED [fuzz] (rt_fuzz.c:258): \/dev\/way-store answered ENOTTY, EPERM or EACCES to all 10521 of its own commands that root made (12000 calls in all): none was reached/'; first_battery; } \
    | guest > "$SCRATCH/rtfuzz.log"
judged fail "an rt fuzz target none of whose commands root reached" rt "$SCRATCH/rtfuzz.log"
{ rt_battery sealed | sed 's/^WAY-RT ok \[lsm\] lsm attack group done$/WAY-RT-FAILED [lsm\/pid-reuse] (rt_lsm.c:1100): fixture: fork 512 of the pid churn: Resource temporarily unavailable/'; first_battery; } \
    | guest > "$SCRATCH/rtfork.log"
judged fail "a pid churn whose fork failed" rt "$SCRATCH/rtfork.log"
{ rt_battery sealed | sed 's/^WAY-RT ok \[audit\] audit attack group done$/WAY-RT-FAILED [audit\/mint-emit] (rt_audit.c:427): fixture: wait for the emitting agent: No child processes/'; first_battery; } \
    | guest > "$SCRATCH/rtwait.log"
judged fail "an emitting agent that could not be waited for" rt "$SCRATCH/rtwait.log"
# The answer race that ran out before the answer (seen once: all 80 attempts before it) can
# no longer happen by count; if the calls do not overlap it says NOTRUN, which is no verdict.
first_battery | sed 's/^WAY-REDTEAM HELD answer_redeem_race .*/WAY-REDTEAM NOTRUN answer_redeem_race no overlap: 80 attempts returned before the answer, 0 were in flight during it, 0 began after it/' \
    | guest > "$SCRATCH/norace.log"
judged fail "an answer race whose calls did not overlap" first "$SCRATCH/norace.log"
# The shape the review named: every attempt was back before the ANSWER call began, and the
# next one, which burnt, came back after it began without having been in flight (it may have
# begun after ANSWER returned). No REDEEM overlapped the ANSWER: NOTRUN, and the run fails.
first_battery | sed 's/^WAY-REDTEAM HELD answer_redeem_race .*/WAY-REDTEAM NOTRUN answer_redeem_race no overlap: 9 attempts were back before the ANSWER call began, 0 were in flight during it, 1 came back after it began without being in flight, 4 began after it returned/' \
    | sed 's/in_flight_during_answer=1 around_answer=1/in_flight_during_answer=0 around_answer=1/' | guest > "$SCRATCH/nooverlap.log"
judged fail "an answer race whose burn began after the answer and nothing was in flight" first "$SCRATCH/nooverlap.log"
grep -q "answer/redeem race" "$SCRATCH/judge.out" || fail "judge: the race without an overlap was not what failed: $(cat "$SCRATCH/judge.out")"
# No attempt after the answer that could have burnt is no finding about the product: NOTRUN,
# which is not one of the scenario's verdicts.
first_battery | sed 's/^WAY-REDTEAM HELD answer_redeem_race .*/WAY-REDTEAM NOTRUN answer_redeem_race all 412 attempts begun after the answer returned were refused EAGAIN for want of an audit record: none of them could burn/' \
    | guest > "$SCRATCH/noburn.log"
judged fail "an answer race none of whose later attempts could burn" first "$SCRATCH/noburn.log"
# The no-burn finding, which now needs attempts made after the answer, is a verdict.
first_battery | sed 's/^WAY-REDTEAM HELD answer_redeem_race .*/WAY-REDTEAM FINDING S2:answer_redeem_race_no_burn the answer was accepted and 3170 attempts begun after it returned, with a wrong secret, burnt nothing (12 more were refused EAGAIN)/' \
    | sed 's/findings=0 failed=0/findings=1 failed=0/' | guest > "$SCRATCH/noburnfinding.log"
judged pass "the no-burn finding" first "$SCRATCH/noburnfinding.log"
# A churn read with no read across a mint did not run; it is listed and does not fail.
first_battery | sed 's/^WAY-REDTEAM HELD audit_read_under_churn.*/WAY-REDTEAM NOTRUN audit_read_under_churn none of 51200 reads returned records across one of the churn'"'"'s 104 mints: no read and mint were seen together/' \
    | guest > "$SCRATCH/nochurn.log"
judged pass "a churn read that met no mint" first "$SCRATCH/nochurn.log"
grep -q 'NOTRUN audit_read_under_churn' "$SCRATCH/judge.out" || fail "judge: the churn read that did not run was not listed"
# A failed peer query is a finding, the battery's product: it is counted and does not fail.
first_battery | sed 's/^WAY-REDTEAM HELD peer_not_pidfd$/WAY-REDTEAM FINDING S2:peer_query_failed WAY_IOC_PEER of a live agent after its setuid exec failed with errno=3/' \
    | sed 's/findings=0 failed=0/findings=1 failed=0/' | guest > "$SCRATCH/peerfinding.log"
judged pass "a failed peer query, as a finding" first "$SCRATCH/peerfinding.log"
grep -q '^judge: 1 open findings' "$SCRATCH/judge.out" || fail "judge: the peer finding was not counted"
# The inconclusive probe is still a case not run, and passes.
first_battery | guest > "$SCRATCH/inconclusive.log"
judged pass "the inconclusive binfmt probe" first "$SCRATCH/inconclusive.log"
ok "a failure line fails the judge whatever the counts say ($n first-battery lines, four rt lines); a finding and an inconclusive probe do not"

# Every verdict the consent scenarios can print is one the judge knows, so a renamed verdict
# cannot leave the judge asking for a line the battery no longer prints.
sed -n '/^\/\* ---------- racing parties ----------/,/^static void at_consent_core/p' "$HERE/guest/redteam.c" \
    | grep -o -E '(HELD\("[a-z_]+"|FINDING\("S[0-9]", "[a-z_]+")' \
    | sed -E 's/HELD\("([a-z_]+)"/HELD \1/; s/FINDING\("(S[0-9])", "([a-z_]+)"/FINDING \1:\2/' | sort -u > "$SCRATCH/verdicts"
[ "$(wc -l < "$SCRATCH/verdicts")" -ge 30 ] || fail "judge: only $(wc -l < "$SCRATCH/verdicts") consent verdicts found in redteam.c"
while read -r verdict; do
    grep -q -F -e "$verdict|" -e "$verdict'" "$HERE/judge.sh" || fail "judge.sh does not know the verdict '$verdict' of redteam.c"
done < "$SCRATCH/verdicts"
ok "judge.sh knows every verdict of the consent scenarios ($(wc -l < "$SCRATCH/verdicts"))"

# 5. The runners end to end, with a stand-in for qemu that prints a prepared log.
[ -w /dev/kvm ] || fail "run-vm.sh refuses to start without /dev/kvm, also for a stand-in"
: > "$SCRATCH/kernel/arch/x86/boot/bzImage"
cat > "$SCRATCH/bin/qemu-system-x86_64" <<'STANDIN'
#!/bin/sh
# Stand-in for host-test.sh: no guest. Prints the prepared serial log.
cat "$RT_HOST_SERIAL"
STANDIN
chmod 755 "$SCRATCH/bin/qemu-system-x86_64"
# runner <pass|fail> <what> <prepared log> <script> <mode>
runner() {
    got=pass
    env PATH="$SCRATCH/bin:$PATH" RT_HOST_SERIAL="$3" WL_KERNEL_OUT="$SCRATCH/kernel" \
        WL_RT_NAME=way-redteam-host WL_RT_SCRATCH="$SCRATCH/first" WL_RT_RT_SCRATCH="$SCRATCH/rt" \
        sh "$HERE/$4" "$5" > "$SCRATCH/run.out" 2>&1 || got=fail
    # The folder run-vm.sh made for the run holds the serial log and nothing else.
    for log in $(sed -n 's/^run-vm: PASS (\(.*\))$/\1/p; s/^run-vm: FAIL, see \(.*\)$/\1/p' "$SCRATCH/run.out"); do
        rm -f "$log"
        rmdir "$(dirname "$log")"
    done
    rm -f "$WL/local/build/initramfs-way-redteam-host.cpio.gz"
    [ "$got" = "$1" ] || fail "$4 $5: $2: $got, expected $1: $(tail -5 "$SCRATCH/run.out")"
    runs=$((runs + 1))
}
runs=0
runner pass "a run that did its work" "$SCRATCH/first.log" run.sh normal
runner fail "scenarios that printed ok fixture" "$SCRATCH/fixture.log" run.sh normal
runner pass "both batteries" "$SCRATCH/rt.log" run-rt.sh normal
runner fail "the first battery alone" "$SCRATCH/first.log" run-rt.sh normal
runner pass "the engine sweep" "$SCRATCH/engine.log" run-rt.sh engine
runner fail "a sealed kernel" "$SCRATCH/rt.log" run-rt.sh engine
runner fail "no interrupted run" "$SCRATCH/nointerrupt.log" run-rt.sh engine
ok "run.sh and run-rt.sh pass and fail the prepared runs they should ($runs runs)"

echo "rt-host-test: PASS ($checks checks)"
