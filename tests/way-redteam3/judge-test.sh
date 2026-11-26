#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host test of judge.sh, the one rule on the legs of the third battery: no guest, no kernel.
# Each leg passes with the verdict lines of a run that did its work (the lines of the wave-13
# integration's runs, kernel main 0d3c4405f, where there are some), and fails when a case
# printed nothing, a line says NOTRUN or NOTHELD (the fixture did not hold, the timing was
# missed), or a verdict line names no case of the list.
# Usage: sh tests/way-redteam3/judge-test.sh   (WL_RT3_JUDGE_SCRATCH: scratch folder)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
HERE=$WL/tests/way-redteam3
SCRATCH=${WL_RT3_JUDGE_SCRATCH:-$WL/local/tmp/way-redteam3-judge}
mkdir -p "$SCRATCH"
export TMPDIR="$SCRATCH" WL_RT3_OUTER=host WL_RT3_KERNEL=host
checks=0
fail() { echo "rt3-judge-test: FAIL $*" >&2; exit 1; }
# judged <pass|fail> <what> <leg> <log> [line the judge must print]
judged() {
    got=pass
    sh "$HERE/judge.sh" "$3" "$4" > "$SCRATCH/judge.out" 2>&1 || got=fail
    [ "$got" = "$1" ] || fail "$2 ($3): judged $got, expected $1: $(cat "$SCRATCH/judge.out")"
    [ -z "${5:-}" ] || grep -q -e "$5" "$SCRATCH/judge.out" || fail "$2 ($3): no line '$5': $(cat "$SCRATCH/judge.out")"
    checks=$((checks + 1))
}
cat > "$SCRATCH/samples" <<'LINES'
connector WAY-RT3-KNOWN inherited connector saw foreign fork pid=109
alg WAY-RT3-HELD AF_ALG module request refused for algif-wayrt3
binfmt WAY-RT3-HELD fs-binfmt_misc module request refused for agent and loaded for root
consent-table WAY-RT3-HELD root control issued and withdrew a ticket before table pressure
consent-table WAY-RT3-HELD consent eight retained slots refused ninth with ENOSPC
consent-table WAY-RT3-HELD closing eight requester descriptors freed a retained slot
consent-table WAY-RT3-HELD consent four waiting places refused fifth with ENOSPC
consent-table WAY-RT3-HELD uid 62014 refused ENOSPC before waiting-place expiry
consent-table WAY-RT3-HELD consent expiry released waiting place
decide WAY-RT3-HELD decision model bound id=2 reason=5
decide WAY-RT3-HELD B4 signed-16 model bound id=2 first_reason=0 winner=1
decide WAY-RT3-HELD caller without DECIDE refused EPERM
decide WAY-RT3-HELD B4 eight extreme-state calls matched host reference reasons=0,0,0,0,0,0,0,0
decide WAY-RT3-HELD global 32-slot limit refused eight distinct principals; queued principals served in completion order
decide WAY-RT3-HELD B3 multiple overlapping queued callers served by bound model
decide WAY-RT3-HELD B3 same agent answered after concurrency reason=0 id=2
decide WAY-RT3-HELD B3 same agent recovered after EAGAIN reason=0 id=2
decide-legacy WAY-RT3-HELD decision model bound id=2 reason=5
decide-legacy WAY-RT ok [decide/hostile] extreme state values answered by the model without a splat
decide-legacy WAY-RT ok [decide/queue] decide flood: 120 answered by the model, 3000 turned away BUSY, 0 unexpected
decide-legacy WAY-RT ok [decide/queue] the queue works again after the flood
decide-legacy WAY-RT ok [decide/bind] bind of schema 0 refused EINVAL
decide-legacy WAY-RT ok [decide/nobody] unprivileged decide call answered (DECIDE inherited; advice only)
decide-legacy WAY-RT ok [decide] decide attack group done
fanotify-passed WAY-RT3-HELD passed agent fanotify group hid the other process pid and file
many-uids WAY-RT3-HELD audit all 3 measured windows <=43/s under 248 other active uids with 1 agents
many-uids WAY-RT3-HELD audit all 3 measured windows <=43/s under 248 other active uids with 16 agents
many-uids WAY-RT3-HELD B1 no measured gain from more agents: one=1008 sixteen=850 pool=0/24
peer-edges WAY-RT3-HELD unminted clone3 process descriptor accepted live then ESRCH after reap
peer-edges WAY-RT3-HELD unminted process descriptor accepted while worker lived
peer-edges WAY-RT3-HELD unminted zombie descriptor accepted until reap
peer-edges WAY-RT3-HELD passed unminted process descriptor remains live until exit
peer-edges WAY-RT3-HELD clone3 thread descriptor refused EINVAL before and after exit
peer-edges WAY-RT3-HELD B2 distinct peer id=1 acts_for=42001 rights=24 flags=1 via clone3, SCM_RIGHTS and pidfs handle
peer-edges WAY-RT3-HELD B2 distinct zombie identity held until reap, then ESRCH
peer-edges WAY-RT3-HELD B2 distinct dead leader id=2 kept identity while worker lived
peer-edges WAY-RT3-HELD B2 pidfd_open(TID, PIDFD_THREAD) and both PIDFD_SELF values refused EINVAL
userns-overlay WAY-RT3-HELD userns overlay read by agent refused EPERM
userns-overlay WAY-RT ok [lsm/agent-userns] kill(v->pid, SIGUSR1) refused as expected
userns-overlay WAY-RT ok [lsm-userns] lsm-userns group done
answer-restarts WAY-RT3-HELD way-ask.service restarted twice and then stopped at its three-start limit
answer-restarts WAY-RT3-HELD wayllm-broker.service restarted twice and then stopped at its three-start limit
audit-lag-cap WAY-RT3-HELD live quoted lag capped at 61s with exit 3
audit-lag-pending WAY-RT3-HELD RT3-4 clean collector lag with in-flight anchor ended INCONCLUSIVE exit 3 after 62s pending=38217
audit-live-race WAY-RT3-HELD live rewrite during retry refused with exit 1
audit-live-race WAY-RT3-HELD live truncate during retry refused with exit 1
ext4 WAY-RT3-HELD RT3-1 a one-byte file with a pointer tree past its end, 50 ms left: returned (1 bytes)
ext4 WAY-RT3-HELD RT3-1 a file whose block map leads back into itself, inside its size: refused (ext4 block map repeats a block)
ext4 WAY-RT3-HELD RT3-1 the same file with the deadline already passed: refused (ext4 read deadline exceeded)
ext4-edges WAY-RT3-HELD ext4 sparse direct block preserves zero hole
ext4-edges WAY-RT3-HELD ext4 duplicate direct block refused: ext4 block map repeats a block
ext4-edges WAY-RT3-HELD ext4 zero-length directory entry refused: malformed ext4 directory entry in inode 2
ext4-edges WAY-RT3-HELD ext4 bigalloc feature refused: unsupported ext4 read-only features 0x200
ext4-edges WAY-RT3-HELD ext4 repeated extent node refused: ext4 extent tree repeats a block
quote-rotation WAY-RT3-HELD first real TPM quote pinned
quote-rotation WAY-RT3-HELD two real TPM quotes require both independent pins
quote-rotation WAY-RT3-HELD quote rotation two-boot guest complete
LINES
legs=$(cut -d' ' -f1 "$SCRATCH/samples" | uniq)
for leg in $legs; do
    sed -n "s/^$leg //p" "$SCRATCH/samples" | sed 's/$/\r/' > "$SCRATCH/$leg.log"
    judged pass "a run that did its work" "$leg" "$SCRATCH/$leg.log" "^WAY-VERDICT way-redteam3/$leg PASS .* not_run=0 not_covered=0 partly_not_applicable=0 partly_not_covered=0 outer=host kernel=host image=-$"
    # Every case is required: each line left out fails the leg.
    n=$(wc -l < "$SCRATCH/$leg.log")
    i=1
    while [ "$i" -le "$n" ]; do
        sed "${i}d" "$SCRATCH/$leg.log" > "$SCRATCH/$leg-missing.log"
        # (decide/queue prints two lines; either alone is the case's verdict.)
        if [ "$leg" != decide-legacy ] || ! sed -n "${i}p" "$SCRATCH/$leg.log" | grep -q 'decide/queue'; then
            judged fail "a case that printed nothing" "$leg" "$SCRATCH/$leg-missing.log" 'NOT RUN .*: printed nothing'
        fi
        i=$((i + 1))
    done
done
# The NOTRUN every run of the userns-overlay leg printed before the positive control was
# made to work: the old step passed on it.
printf '%s\n' "WAY-RT3-NOTRUN ordinary user's overlay read unavailable: Permission denied; direct read Permission denied" > "$SCRATCH/userns-notrun.log"
judged fail "the old userns-overlay outcome" userns-overlay "$SCRATCH/userns-notrun.log" "NOT RUN userns-overlay/agent-read: ordinary user's overlay read unavailable"
# The decide-legacy leg's queue case that hit audit backpressure: the old step passed on it.
sed 's/^WAY-RT ok \[decide\/queue\] the queue works again.*/WAY-RT-NOTRUN [decide\/queue] the call after the flood hit audit backpressure (Resource temporarily unavailable) on all 41 calls over ten seconds: whether the queue is free was not seen/' \
    "$SCRATCH/decide-legacy.log" > "$SCRATCH/legacy-notrun.log"
judged fail "the old decide-legacy outcome" decide-legacy "$SCRATCH/legacy-notrun.log" 'NOT RUN decide/queue: the call after the flood'
# A fixture that did not hold is no verdict: NOT RUN, named by its case.
printf '%s\n' 'WAY-RT3-NOTHELD live lag pending: the collector did not reach the cap in 62 s' > "$SCRATCH/notheld.log"
judged fail "a fixture that did not hold" audit-lag-pending "$SCRATCH/notheld.log" 'NOT RUN audit-lag-pending/RT3-4: live lag pending'
printf '%s\n' 'WAY-RT3-NOTRUN AF_ALG did not produce a module-request refusal' > "$SCRATCH/alg-notrun.log"
judged fail "an AF_ALG probe that saw no request" alg "$SCRATCH/alg-notrun.log" 'NOT RUN alg/module-request'
# A NOTRUN no pattern names is still NOT RUN; a verdict no pattern names makes the list stale.
{ cat "$SCRATCH/alg.log"; echo 'WAY-RT3-NOTRUN a new probe of the leg was not reached'; } > "$SCRATCH/alg-new.log"
judged fail "a NOTRUN of no named case" alg "$SCRATCH/alg-new.log" 'NOT RUN (unnamed) a new probe'
{ cat "$SCRATCH/alg.log"; echo 'WAY-RT3-HELD a new verdict the list does not know'; } > "$SCRATCH/alg-stale.log"
judged fail "a verdict of no named case" alg "$SCRATCH/alg-stale.log" 'FAILED (unnamed) a new verdict'
# Two verdict lines for one case named by a pattern: a contradiction (or a forged line).
{ cat "$SCRATCH/alg.log"; echo 'WAY-RT3-OPEN AF_ALG module request was not refused for algif-wayrt3'; } > "$SCRATCH/alg-two.log"
judged fail "two verdicts of one case" alg "$SCRATCH/alg-two.log" 'FAILED alg/module-request: 2 verdict lines'
# A verdict line inside the guest's kernel-log dump is no verdict.
{ echo 'WAY-KMSG-BEGIN'; cat "$SCRATCH/alg.log"; echo 'WAY-KMSG-END 0'; } > "$SCRATCH/alg-dump.log"
judged fail "a verdict only inside the kernel-log dump" alg "$SCRATCH/alg-dump.log" 'NOT RUN alg/module-request: printed nothing'
# A finding is a verdict; KNOWN is one.
judged pass "a known finding" connector "$SCRATCH/connector.log" 'PASS cases=1 held=0 open=1 '
sed 's/^WAY-RT3-HELD RT3-1 a one-byte file.*/WAY-RT3-OPEN RT3-1 a one-byte file with a pointer tree past its end: the reader was still walking 5 s later/' \
    "$SCRATCH/ext4.log" > "$SCRATCH/ext4-open.log"
judged pass "an open finding" ext4 "$SCRATCH/ext4-open.log" 'PASS cases=3 held=2 open=1 '
# A failure line fails, whatever else the leg printed.
{ cat "$SCRATCH/peer-edges.log"; echo 'WAY-RT3-FAILED parent namespace maps errno=1'; } > "$SCRATCH/peer-failed.log"
judged fail "a failure line" peer-edges "$SCRATCH/peer-failed.log" 'FAILED'
python3 "$WL/tools/redteam-verdict.py" --cases "$HERE/cases.toml" --check > /dev/null || fail "cases.toml is refused"
echo "rt3-judge-test: PASS ($checks judged logs over $(echo $legs | wc -w) legs)"
