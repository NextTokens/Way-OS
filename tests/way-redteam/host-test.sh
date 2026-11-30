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
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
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
RT_ENGINE_SRC=$SCRATCH/engine_src.rs
export RT_ENGINE_SRC
toolroot_sh "$WL/tools/toolroot-bin/rustc-kernel" --edition 2021 -C opt-level=2 \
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

# 4. judge.sh. The parts of a log of a run that did its work: the lines below, and a verdict
# for each other case cases.toml requires (filler()). RT_JUDGE names the judge under test
# (default judge.sh; the judge of an earlier tree can be put through the same logs).
RT_JUDGE=${RT_JUDGE:-$HERE/judge.sh}
# filler <set> <prefix> <suffix>: a verdict line for every case of a set of cases.toml that
# the lines on standard input do not name.
filler() {
    python3 -c '
import re, sys, tomllib
data = tomllib.load(open(sys.argv[1], "rb"))
seen = set()
for line in sys.stdin:
    m = re.match(r"WAY-REDTEAM \S+ (?:S\d:)?(\S+)|WAY-RT\S* (?:ok |\S+ )?\[([^]]+)\]", line)
    if m:
        seen.add(m[1] or m[2])
for case in data["sets"][sys.argv[2]]:
    if case not in seen:
        print(sys.argv[3] + case + sys.argv[4])
' "$HERE/cases.toml" "$@"
}
first_battery() {
    first_lines > "$SCRATCH/first.part"
    { grep -v '^WAY-REDTEAM summary' "$SCRATCH/first.part"
      filler first-battery 'WAY-REDTEAM HELD ' ' (host filler)' < "$SCRATCH/first.part"
      grep '^WAY-REDTEAM summary' "$SCRATCH/first.part"; }
}
first_lines() {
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
    rt_lines "$1" > "$SCRATCH/rt.part"
    { grep -v '^WAY-RT done' "$SCRATCH/rt.part"
      filler rt-battery 'WAY-RT ok [' '] host filler' < "$SCRATCH/rt.part"
      grep '^WAY-RT done' "$SCRATCH/rt.part"; }
}
rt_lines() {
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
    # run-vm.sh requires: its commitment first, its hand-over of the kernel log, whose end
    # line carries the test's exit status, the power-off.
    secret=5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de
    {
        echo "[    0.000000] Linux version 7.3.4"
        echo "WAY-INIT commit=$(printf %s "$secret" | sha256sum | cut -c1-64)"
        echo "WAY-BOOT kernel=7.3.4"; cat; echo "WAY-TEST exit=0"
        echo "WAY-KMSG-BEGIN"; echo "5,0,0,-;Linux version 7.3.4"
        echo "WAY-DONE"; echo "WAY-KMSG-END $secret last=0 status=0 tail=console"
        echo "[    9.000001] WAY-HANDOVER console open $(printf %s "$secret" | sha256sum | cut -c1-16)"
        echo "[    9.000002] reboot: Power down"
    } | sed 's/$/\r/'
}
# judged <pass|fail> <what> <mode> <log>
judged() {
    got=pass
    WL_RT_OUTER=host WL_RT_KERNEL=host sh "$RT_JUDGE" "$3" "$4" > "$SCRATCH/judge.out" 2>&1 || got=fail
    [ "$got" = "$1" ] || fail "judge: $2: judged $got, expected $1: $(cat "$SCRATCH/judge.out")"
    logs=$((logs + 1))
}
logs=0
first_battery | guest > "$SCRATCH/first.log"
judged pass "the first battery" first "$SCRATCH/first.log"
# The case out of the battery's claims is counted apart, as NOT COVERED, and named.
grep -q '^WAY-VERDICT way-redteam/first PASS cases=41 held=41 open=0 failed=0 not_applicable=0 not_run=0 not_covered=1(agent_binfmt_request_refused) partly_not_applicable=0 partly_not_covered=0 outer=host kernel=host image=-$' \
    "$SCRATCH/judge.out" || fail "judge: the result line of the first battery: $(cat "$SCRATCH/judge.out")"
{ rt_battery sealed; first_battery; } | guest > "$SCRATCH/rt.log"
judged pass "both batteries on a sealed kernel" rt "$SCRATCH/rt.log"
# The six sealed engine cases are not applicable on this profile, listed, and counted apart.
grep -q '^WAY-VERDICT way-redteam/rt PASS .* not_applicable=6(engine/hostile-files,engine/run-edges,engine/churn,engine/interrupt,engine/dropped-use,engine/nobody) not_run=0 ' \
    "$SCRATCH/judge.out" || fail "judge: the sealed engine cases were not counted apart: $(cat "$SCRATCH/judge.out")"
grep -q '^WAY-VERDICT way-redteam/rt NOT APPLICABLE engine/churn: CONFIG_WAY_ENGINE_TEST is not set' "$SCRATCH/judge.out" ||
    fail "judge: a case not applicable was not listed with its reason"
judged fail "a sealed kernel in engine mode" engine "$SCRATCH/rt.log"
{ rt_battery unsealed; first_battery; } | guest > "$SCRATCH/engine.log"
judged pass "the engine sweep" engine "$SCRATCH/engine.log"
# The engine variant's run has no [engine/sealed] case, which the rt profile requires.
judged fail "the engine sweep, judged on the rt profile" rt "$SCRATCH/engine.log"
grep -q 'NOT RUN engine/sealed: printed nothing' "$SCRATCH/judge.out" || fail "judge: the missing case was not named"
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
grep -q '^WAY-VERDICT way-redteam/first PASS .* open=1 ' "$SCRATCH/judge.out" || fail "judge: the finding was not counted"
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
# A churn read with no read across a mint did not run: NOT RUN, and the run fails.
first_battery | sed 's/^WAY-REDTEAM HELD audit_read_under_churn.*/WAY-REDTEAM NOTRUN audit_read_under_churn none of 51200 reads returned records across one of the churn'"'"'s 104 mints: no read and mint were seen together/' \
    | guest > "$SCRATCH/nochurn.log"
judged fail "a churn read that met no mint" first "$SCRATCH/nochurn.log"
grep -q 'NOT RUN audit_read_under_churn: none of 51200 reads' "$SCRATCH/judge.out" || fail "judge: the churn read that did not run was not named"
# A failed peer query is a finding, the battery's product: it is counted and does not fail.
# (The query is the one of peer_agent_survives_exec, in place of that case's HELD.)
first_battery | sed 's/^WAY-REDTEAM HELD peer_agent_survives_exec .*/WAY-REDTEAM FINDING S2:peer_query_failed WAY_IOC_PEER of a live agent after its setuid exec failed with errno=3/' \
    | sed 's/findings=0 failed=0/findings=1 failed=0/' | guest > "$SCRATCH/peerfinding.log"
judged pass "a failed peer query, as a finding" first "$SCRATCH/peerfinding.log"
grep -q '^WAY-VERDICT way-redteam/first PASS .* open=1 ' "$SCRATCH/judge.out" || fail "judge: the peer finding was not counted"
# The inconclusive binfmt probe is out of the battery's claims (NOT COVERED): it passes,
# counted apart, never as a verdict.
first_battery | guest > "$SCRATCH/inconclusive.log"
judged pass "the inconclusive binfmt probe" first "$SCRATCH/inconclusive.log"
ok "a failure line fails the judge whatever the counts say ($n first-battery lines, four rt lines); a finding and a case out of the claims do not"

# The one rule (tools/redteam-verdict.py with cases.toml). Each of these logs passed the judge
# of main before the rule (put RT_JUDGE=<that judge> to see it).
rules=0
rule() { # <pass|fail> <what> <mode> <log> <line the judge must print>
    judged "$1" "$2" "$3" "$4"
    grep -q -e "$5" "$SCRATCH/judge.out" || fail "judge: $2: no line '$5': $(cat "$SCRATCH/judge.out")"
    rules=$((rules + 1))
}
# A required case that printed nothing at all.
first_battery | grep -v 'peer_reserved' | guest > "$SCRATCH/rule-missing.log"
rule fail "a required case missing" first "$SCRATCH/rule-missing.log" 'NOT RUN peer_reserved: printed nothing'
{ rt_battery sealed | grep -v '\[store/seal\]'; first_battery; } | guest > "$SCRATCH/rule-rtmissing.log"
rule fail "a required rt case missing" rt "$SCRATCH/rule-rtmissing.log" 'NOT RUN store/seal: printed nothing'
# A "not run" no list names.
first_battery | sed 's/^WAY-REDTEAM HELD audit_gap_stated .*/WAY-REDTEAM NOTRUN audit_gap_stated all 150 records of each of three floods were taken: there is nothing to be stated/' \
    | guest > "$SCRATCH/rule-notrun.log"
rule fail "an unlisted not run" first "$SCRATCH/rule-notrun.log" 'NOT RUN audit_gap_stated: all 150'
{ rt_battery sealed | sed 's/^WAY-RT ok \[decide\/bind\] .*/WAY-RT-NOTRUN [decide\/bind] past deadline hit audit backpressure (Resource temporarily unavailable) on all 41 calls over ten seconds: the answer was not seen/'; first_battery; } \
    | guest > "$SCRATCH/rule-rtnotrun.log"
rule fail "an unlisted rt not run" rt "$SCRATCH/rule-rtnotrun.log" 'NOT RUN decide/bind: past deadline'
# A "not run" by a name no list has (a renamed or new case).
first_battery | sed 's/^WAY-REDTEAM HELD peer_reserved .*/WAY-REDTEAM NOTRUN peer_reserved_new not built/' | guest > "$SCRATCH/rule-unnamed.log"
rule fail "a not run of a case the list does not have" first "$SCRATCH/rule-unnamed.log" 'NOT RUN peer_reserved_new: not in the list'
# A "not applicable" on a profile its entry does not name: the SAK cases are not applicable
# on the engine profile only.
first_battery | sed 's/^WAY-REDTEAM HELD sak_write .*/WAY-REDTEAM NOTRUN sak_write \/dev\/way-sak is not built in this kernel/' | guest > "$SCRATCH/rule-naprofile.log"
rule fail "not applicable on a profile the list does not name" first "$SCRATCH/rule-naprofile.log" 'NOT RUN sak_write: /dev/way-sak is not built'
{ rt_battery unsealed | sed 's/^WAY-RT ok \[engine\/churn\] .*/WAY-RT-NOTRUN [engine\/churn] needs a raw model load, which this kernel seals: run-rt.sh engine runs it/'; first_battery; } \
    | guest > "$SCRATCH/rule-naengine.log"
rule fail "a sealed engine case on the engine profile" engine "$SCRATCH/rule-naengine.log" 'NOT RUN engine/churn: needs a raw model load'
# A listed not applicable passes on its profile and is counted apart (also: the rt.log above).
{ rt_battery unsealed; first_battery | sed 's/^WAY-REDTEAM HELD \(sak_[a-z_]*\) .*/WAY-REDTEAM NOTRUN \1 \/dev\/way-sak is not built in this kernel/'; } \
    | guest > "$SCRATCH/rule-na.log"
rule pass "not applicable where the list names it" engine "$SCRATCH/rule-na.log" \
    'PASS .* not_applicable=3(sak_double_open,sak_unprivileged_open,sak_write) '
# A not-applicable text that is not the listed one is not covered by the entry.
{ rt_battery unsealed; first_battery | sed 's/^WAY-REDTEAM HELD sak_write .*/WAY-REDTEAM NOTRUN sak_write the device did not answer in time/'; } \
    | guest > "$SCRATCH/rule-natext.log"
rule fail "another reason than the listed one" engine "$SCRATCH/rule-natext.log" 'NOT RUN sak_write: the device did not answer'
# A case the README calls NOT COVERED that gives a verdict: the list is out of date.
first_battery | sed 's/^WAY-REDTEAM NOTRUN agent_binfmt_request_refused .*/WAY-REDTEAM HELD agent_binfmt_request_refused/' | guest > "$SCRATCH/rule-ncverdict.log"
rule fail "a not-covered case with a verdict" first "$SCRATCH/rule-ncverdict.log" 'listed NOT COVERED but gave a verdict'
# A list with a case in both lists, or not applicable on a profile it is not required on, is
# refused before any log is read.
python3 - "$HERE/cases.toml" "$SCRATCH" <<'PY'
import sys
src = open(sys.argv[1]).read()
both = src + '\n[[not_covered]]\ncase = "engine/churn"\nreason = "in both lists"\n'
open(sys.argv[2] + '/both.toml', 'w').write(both)
required = src + '\n[[not_covered]]\ncase = "peer_reserved"\nreason = "required and not covered"\n'
open(sys.argv[2] + '/required.toml', 'w').write(required)
noreason = src.replace('reason = "CONFIG_WAY_SAK is not set in the engine variant (no way-sak.config); run.sh and run-rt.sh normal run the case"', 'reason = ""', 1)
open(sys.argv[2] + '/noreason.toml', 'w').write(noreason)
everywhere = src + '\n[[not_applicable]]\ncase = "peer_reserved"\nprofiles = ["first", "rt", "engine"]\nreason = "everywhere"\n'
open(sys.argv[2] + '/everywhere.toml', 'w').write(everywhere)
PY
for bad in both required noreason everywhere; do
    st=0
    python3 "$WL/tools/redteam-verdict.py" --cases "$SCRATCH/$bad.toml" --profile first \
        --outer host --kernel host "$SCRATCH/first.log" > "$SCRATCH/list.out" 2>&1 || st=$?
    [ "$st" = 2 ] && grep -q 'the list is refused' "$SCRATCH/list.out" ||
        fail "the list $bad was not refused ($st): $(cat "$SCRATCH/list.out")"
    rules=$((rules + 1))
done
python3 "$WL/tools/redteam-verdict.py" --cases "$HERE/cases.toml" --check > /dev/null || fail "cases.toml is refused"
ok "the one rule: a missing case, an unlisted not run, not applicable on another profile or for another reason, and a stale not-covered entry fail; a listed not applicable passes, counted apart; four bad lists are refused ($rules checks)"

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

# 4c. The retries of the timing cases (guest/rt_retry.h, the decision redteam.c and rt_audit.c
# use): an attempt that saw a verdict or a failure is final, whatever its timing; only an
# attempt that neither reached its question nor decided anything is tried again.
cat > "$SCRATCH/retry-test.c" <<'C'
#include <stdio.h>
#include "rt_retry.h"
int main(void)
{
	int bad = 0;
	/* attempt 1 missed its timing but saw a finding: judged, not retried away */
	bad |= rt_try_next(0, 1, 1, 3) != RT_TRY_JUDGE;
	bad |= rt_try_next(0, 1, 2, 3) != RT_TRY_JUDGE;
	bad |= rt_try_next(1, 0, 1, 3) != RT_TRY_JUDGE;
	bad |= rt_try_next(1, 1, 3, 3) != RT_TRY_JUDGE;
	bad |= rt_try_next(0, 0, 1, 3) != RT_TRY_AGAIN;
	bad |= rt_try_next(0, 0, 2, 3) != RT_TRY_AGAIN;
	bad |= rt_try_next(0, 0, 3, 3) != RT_TRY_NOTRUN;
	return bad;
}
C
gcc -Wall -Wextra -Werror -I "$HERE/guest" -o "$SCRATCH/retry-test" "$SCRATCH/retry-test.c" && "$SCRATCH/retry-test" ||
    fail "rt_retry.h: an attempt that decided something can be tried again"
# The callers' loop (redteam.c, rt_audit.c): an attempt, then rt_try_next; again only on
# RT_TRY_AGAIN; the attempt that ended the loop is the one judged. Attempt 1 missed its timing
# and saw a verdict: exactly one attempt runs, and it is judged (OPEN), never retried away.
cat > "$SCRATCH/retry-loop.c" <<'C'
#include <stdio.h>
#include "rt_retry.h"
static char loop(const int script[3][2], int *ran)
{
	int attempt;

	*ran = 0;
	for (attempt = 1;; attempt++) {
		++*ran;
		if (rt_try_next(script[attempt - 1][0], script[attempt - 1][1], attempt, 3) != RT_TRY_AGAIN)
			break;
	}
	return script[attempt - 1][1] ? 'O' : script[attempt - 1][0] ? 'H' : 'N';
}
int main(void)
{
	static const struct { int script[3][2]; int ran; char out; } t[] = {
		{ { { 0, 1 }, { 1, 0 }, { 1, 0 } }, 1, 'O' }, /* missed and broken, then clean */
		{ { { 0, 0 }, { 0, 1 }, { 1, 0 } }, 2, 'O' },
		{ { { 0, 0 }, { 0, 0 }, { 1, 0 } }, 3, 'H' },
		{ { { 0, 0 }, { 0, 0 }, { 0, 0 } }, 3, 'N' },
		{ { { 1, 0 }, { 0, 1 }, { 0, 1 } }, 1, 'H' },
	};
	int bad = 0;
	for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		int ran;
		char out = loop(t[i].script, &ran);
		if (ran != t[i].ran || out != t[i].out) {
			printf("loop %u: %d attempts, %c; wanted %d, %c\n", i, ran, out, t[i].ran, t[i].out);
			bad = 1;
		}
	}
	return bad;
}
C
gcc -Wall -Wextra -Werror -I "$HERE/guest" -o "$SCRATCH/retry-loop" "$SCRATCH/retry-loop.c" && "$SCRATCH/retry-loop" ||
    fail "rt_retry.h in the callers' loop: an attempt that saw a verdict was tried again"
# Every call site, by its exact arguments (the decided expression is what the review asked to pin).
for site in 'rt_try_next(mine->refused > 0, flood != 0 || read < 0 || mine->other, attempt, 3) == RT_TRY_AGAIN' \
            'rt_try_next(during > 0, churn || churn_late || bad || !mine->taken, attempt, 3) == RT_TRY_AGAIN'; do
    [ "$(grep -c -F "$site" "$HERE/guest/redteam.c")" = 1 ] || fail "redteam.c: the retry is no longer decided as: $site"
done
# rt_audit.c's second site spans two lines: the sites are read with each run of white space,
# line ends included, as one space.
for site in 'rt_try_next(ok > 0, !again || other || ok > 110, attempt, 3) != RT_TRY_AGAIN' \
            'rt_try_next(h->emits && h->reads && h->records, started != 6 || h->errors, attempt, 3) != RT_TRY_AGAIN'; do
    [ "$(tr -s ' \t\n' '   ' < "$HERE/guest/rt_audit.c" | grep -o -F "$site" | wc -l)" = 1 ] ||
        fail "rt_audit.c: the retry is no longer decided as: $site"
done
[ "$(grep -c 'rt_try_next(' "$HERE/guest/redteam.c")" = 2 ] && [ "$(grep -c 'rt_try_next(' "$HERE/guest/rt_audit.c")" = 2 ] ||
    fail "rt_try_next is called at other sites than the four checked here"
ok "a timing case's retry never replaces an attempt that saw a verdict or a failure (rt_retry.h, four sites)"

# 5. The runners end to end, with a stand-in for qemu that prints a prepared log.
[ -w /dev/kvm ] || fail "run-vm.sh refuses to start without /dev/kvm, also for a stand-in"
: > "$SCRATCH/kernel/arch/x86/boot/bzImage"
# The stand-in kernel, shaped as a guest build booted from the pinned image's own kernel, so the
# runners take it (tools/kernel-guest-verify.sh --boot) and this test judges only the judges.
WL="$WL" sh "$WL/tests/way-tools/standin-kernel.sh" "$SCRATCH/kernel"
cat > "$SCRATCH/bin/qemu-system-x86_64" <<'STANDIN'
#!/bin/sh
# Stand-in for host-test.sh: no guest. Prints the prepared serial log.
cat "$RT_HOST_SERIAL"
STANDIN
chmod 755 "$SCRATCH/bin/qemu-system-x86_64"
# How run-vm.sh is read (tools/run-reasons.sh, tools/run-vm-verdict.sh): its status, its own
# last line, which run.sh and run-rt.sh keep in a file of their scratch, and its record of
# reasons; with them, stand-ins for a console copy that fails, early or late, which no negative
# case may take for its own failure.
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
run_vm_failing_copies "$SCRATCH/copies"
RT_HOST_PATH=""
# Each run's record of reasons, named here (it reaches run-vm.sh through run.sh's environment).
WL_VM_RECORD=$SCRATCH/record
export WL_VM_RECORD
# judged_after <run-vm.sh's output> <run.sh's output>: judge.sh's own lines, those run.sh printed
# after run-vm.sh's verdict line (judge.sh runs after it, and nothing the guest printed stands
# there), never a line of the guest's.
judged_after() {
    awk -v verdict="$(sed -n '$p' "$1")" '
        $0 == verdict { n = 0; next }
        { keep[++n] = $0 }
        END { for (i = 1; i <= n; i++) print keep[i] }' "$2"
}
# runner_got <pass|fail> <what> <prepared log> <script> <mode> [judge.sh's failing rule...]: the
# run's result in $got. Every case here is judged by judge.sh after run-vm.sh passed: pass or
# fail when run-vm.sh's own last line is its PASS with an empty record, and judge.sh gives its
# PASS, or its FAIL with exactly the failing rules named (its lines "judge: FAIL <rule>", as a
# set; never a substring, never the guest's text). A failing status alone is not a failure as
# expected.
runner_got() {
    case $4 in run.sh) own=$SCRATCH/first/way-redteam-host.log ;; *) own=$SCRATCH/rt/way-redteam-host.log ;; esac
    rm -f "$own" "$WL_VM_RECORD"
    status=0
    env PATH="${RT_HOST_PATH:+$RT_HOST_PATH:}$SCRATCH/bin:$PATH" RT_HOST_SERIAL="$3" WL_KERNEL_OUT="$SCRATCH/kernel" \
        WL_RT_NAME=way-redteam-host WL_RT_SCRATCH="$SCRATCH/first" WL_RT_RT_SCRATCH="$SCRATCH/rt" \
        sh "$HERE/$4" "$5" > "$SCRATCH/run.out" 2>&1 || status=$?
    got=pass
    [ "$status" -eq 0 ] || got=fail
    if ! log=$(run_vm_log "$own" 0); then
        got="$got, without run-vm.sh's PASS as its last line"
        log=$(run_vm_log "$own" 1) || log=""
    elif [ ! -f "$WL_VM_RECORD" ] || [ -s "$WL_VM_RECORD" ]; then
        got="$got, without run-vm.sh's empty record"
    fi
    judged=$(judged_after "$own" "$SCRATCH/run.out")
    want=$1
    shift 5
    if [ "$want" = pass ]; then
        printf '%s\n' "$judged" | grep -q '^judge: PASS (' || got="$got, without judge.sh's PASS"
    else
        rules=$(printf '%s\n' "$judged" | grep '^judge: FAIL ' | grep -v '^judge: FAIL (' | LC_ALL=C sort -u || :)
        named=$(printf '%s\n' "$@" | LC_ALL=C sort -u)
        if [ "$#" -eq 0 ] || [ "$rules" != "$named" ] || ! printf '%s\n' "$judged" | grep -q '^judge: FAIL ('; then
            got="$got, judge.sh's failing rules: $(printf '%s' "$rules" | tr '\n' '|')"
        fi
    fi
    # The folder run-vm.sh made for the run holds the serial log and its record, nothing else.
    rt_codes=""
    if [ -n "$log" ]; then
        rt_codes=$(reasons_codes "$WL_VM_RECORD" | tr '\n' ' ') || rt_codes="(unreadable)"
        rm -f "$log" "${log%/*}/reasons"
        rmdir "${log%/*}"
    fi
    rm -f "$WL/local/build/initramfs-way-redteam-host.cpio.gz"
}
runner() {
    runner_got "$@"
    [ "$got" = "$1" ] || fail "$4 $5: $2: $got, expected $1: $(tail -5 "$SCRATCH/run.out")"
    runs=$((runs + 1))
}
runs=0
runner pass "a run that did its work" "$SCRATCH/first.log" run.sh normal
runner fail "scenarios that printed ok fixture" "$SCRATCH/fixture.log" run.sh normal \
    "judge: FAIL the first battery's expiry scenario gave no verdict"
runner pass "both batteries" "$SCRATCH/rt.log" run-rt.sh normal
runner fail "the first battery alone" "$SCRATCH/first.log" run-rt.sh normal \
    "judge: FAIL the rt battery did not reach its last line with failed=0" \
    "judge: FAIL the rt battery's lsm group did not finish" "judge: FAIL the rt battery's consent group did not finish" \
    "judge: FAIL the rt battery's audit group did not finish" "judge: FAIL the rt battery's decide group did not finish" \
    "judge: FAIL the rt battery's store group did not finish" "judge: FAIL the rt battery's fuzz group did not finish" \
    "judge: FAIL the rt battery's engine group did not finish" \
    "judge: FAIL the one rule of the batteries failed (the WAY-VERDICT lines above)"
runner pass "the engine sweep" "$SCRATCH/engine.log" run-rt.sh engine
runner fail "a sealed kernel" "$SCRATCH/rt.log" run-rt.sh engine \
    "judge: FAIL the engine was sealed: the hostile-model sweep did not run" \
    "judge: FAIL the engine's test-only switch was not on" \
    "judge: FAIL the hostile-model sweep did not finish on an unsealed engine" \
    "judge: FAIL no long run was interrupted (engine/interrupt)" \
    "judge: FAIL an engine case did not run in engine mode" \
    "judge: FAIL the one rule of the batteries failed (the WAY-VERDICT lines above)"
runner fail "no interrupted run" "$SCRATCH/nointerrupt.log" run-rt.sh engine \
    "judge: FAIL no long run was interrupted (engine/interrupt)" \
    "judge: FAIL the one rule of the batteries failed (the WAY-VERDICT lines above)"
# The same negative case, its console copy failed early and late: the run fails, not as the case
# expects.
for copy in early late; do
    RT_HOST_PATH=$SCRATCH/copies/$copy
    runner_got fail "no interrupted run" "$SCRATCH/nointerrupt.log" run-rt.sh engine \
        "judge: FAIL no long run was interrupted (engine/interrupt)" \
        "judge: FAIL the one rule of the batteries failed (the WAY-VERDICT lines above)"
    RT_HOST_PATH=""
    [ "$got" != fail ] || fail "run-rt.sh engine: a console copy that failed $copy was taken for the case's own failure"
    case " $rt_codes " in *" copy "*) ;; *) fail "run-rt.sh engine: a console copy that failed $copy is not in run-vm.sh's record: $rt_codes" ;; esac
done
ok "run.sh and run-rt.sh pass and fail the prepared runs they should, for the reasons they should ($runs runs; a console copy that failed early or late is no expected failure)"

echo "rt-host-test: PASS ($checks checks)"
