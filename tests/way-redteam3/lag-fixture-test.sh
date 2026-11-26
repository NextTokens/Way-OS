#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host test of the live audit-lag fixture (audit-lag-fixture.sh) and of the host's verdict on
# its runs (lag-verdict.sh), no guest:
#   - journal_tail reads the last record of a WAL in the real frame layout past checkpoint
#     frames, and refuses a GAP or a frame without magic;
#   - fixture_check calls a run NOT HELD when a verifier sample met the journal at the head,
#     when the verifier ended on lag before the final arrangement, on gaps, on a last sample
#     that is not the final journal, and on a cap sample with the wrong tail; it lets the
#     product's verdict decide otherwise;
#   - fixture_wait kills a verifier that has not ended by its bound and fails, exit 1, with a
#     line naming a product failure;
#   - lag-verdict.sh passes a run only on a verdict line: NOTHELD exits 4, NOTRUN or no line
#     fails, and the line of a finding recorded as fixed (RT3-4's OPEN) fails as a regression.
#     Exit table: NOTHELD 4; fixed finding's line 1; failed run 1; no verdict line 1; HELD 0.
# With "sim" it also runs the whole fixture for both tails against stand-ins (lag-fixture-sim.py)
# whose collector drains everything in every pulse (the case the old fixture lost) and whose
# verifier answers VERIFIED at any caught-up sample: each must end at the cap with exit 3 and
# the tail asked for. About two and a half minutes. The simulation is a host aid for working on
# the fixture's shell logic, not gate evidence: its stand-ins only imitate the kernel, the
# collector and the verifier; the guest runs of run-audit-lag-*.sh are the proof.
# Usage: sh tests/way-redteam3/lag-fixture-test.sh [sim]
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
HERE=$WL/tests/way-redteam3
base=${TMPDIR:-$WL/local/tmp/way-redteam3}
mkdir -p "$base"
SCRATCH=$(mktemp -d "$base/lag-fixture-test-XXXXXX")
pids=
cleanup() {
    for pid in $pids; do kill -CONT "$pid" 2>/dev/null || :; kill "$pid" 2>/dev/null || :; done
    rm -rf "${SCRATCH:?}"
}
trap cleanup EXIT
export PYTHONDONTWRITEBYTECODE=1
failures=0
bad() { echo "lag-fixture-test: FAIL $*"; failures=$((failures + 1)); }
sim() { SIM=$SCRATCH python3 -I "$HERE/lag-fixture-sim.py" "$@"; }

# fixture <want status> <want text> <name> <shell code run with the fixture sourced>
fixture() {
    out=$( (fixture_name=test WAY_RESULTS=$SCRATCH/r log=$SCRATCH/wal
        . "$HERE/audit-lag-fixture.sh"; eval "$4") 2>&1) && got=0 || got=$?
    case "$got:$out" in
    "$1:"*"$2"*) echo "lag-fixture-test: $3: $got as expected${out:+: $out}" ;;
    *) bad "$3: expected $1 with '$2', got $got: $out" ;;
    esac
}
sim wal "$SCRATCH/wal" 0 1:1:1 1:9:2 1:2:3 3 6 7
fixture 0 'seq=3 kind=2' 'the last record past checkpoint frames' 'journal_tail; echo "seq=$j_seq kind=$j_kind"'
sim wal "$SCRATCH/wal" 0 1:1:1 1:9:2 2
fixture 4 'holds a GAP' 'a GAP in the journal' journal_tail
sim wal "$SCRATCH/wal" 0 1:1:1
printf 'XXXXXXXX' | dd of="$SCRATCH/wal" bs=1 seek=512 conv=notrunc 2>/dev/null
fixture 4 'no frame magic' 'a frame without magic' journal_tail

# fixture_check on verifier transcripts. retry <journal> <head> <pending> <anchored>
mkdir -p "$SCRATCH/r"
retry() { echo "way-auditlog: live check retrying; journal_seq=$1 kernel_head=$2 pending=$3 anchored=$4"; }
cap() { echo "way-auditlog: inconclusive: collector lag: the collector did not catch up with the kernel head; journal_seq=$1 kernel_head=$2 pending=$3 anchored=$4 expected_pcr=00"; }
transcript() { # <gaps> <lines...>
    gaps=$1; shift
    printf '%s\n' "$@" > "$SCRATCH/r/lagged.log"
    echo "boot=00 intact=yes anchored=quoted records=1 gaps=$gaps dropped=0 unstated=0 breaks=0" >> "$SCRATCH/r/lagged.log"
}
final() { echo "final t=5660 journal=$1 kind=2 head=$2 anchored=$2 tail=x" > "$SCRATCH/r/fixture.log"; }
nofinal() { echo 'start t0=0' > "$SCRATCH/r/fixture.log"; }

# The integration's lag-cap run: a sample at the head, then VERIFIED.
nofinal; transcript 0 "$(retry 9 3099 8 8)" "$(retry 37152 37152 37151 37151)" "$(retry 37152 38093 37151 37151)"
fixture 4 'a verifier sample saw the journal at the kernel head' 'a caught-up sample' 'rc=0 tail=anchored; fixture_check'
# The integration's lag-pending run: lag only, but it ended before any final arrangement.
nofinal; transcript 0 "$(retry 8 3101 7 7)" "$(cap 38219 38580 38217 38218)"
fixture 4 'ended before the final arrangement' 'lag without the final arrangement' 'rc=3 tail=in-flight; fixture_check'
final 100 102; transcript 0 "$(retry 9 3099 8 8)" "$(retry 100 102 99 99)" "$(cap 100 102 99 99)"
fixture 0 '' 'an anchored tail held to the cap' 'rc=3 tail=anchored; fixture_check'
fixture 4 'has no anchor in flight' 'an in-flight tail that is anchored at the cap' 'rc=3 tail=in-flight; fixture_check'
final 100 101; transcript 0 "$(retry 9 3099 8 8)" "$(cap 100 101 100 97)"
fixture 0 '' 'an in-flight tail held to the cap' 'rc=3 tail=in-flight; fixture_check'
fixture 4 'has an anchor in flight' 'an anchored tail with an anchor in flight' 'rc=3 tail=anchored; fixture_check'
final 100 102; transcript 3 "$(retry 9 3099 8 8)" "$(cap 100 102 99 99)"
fixture 4 'states 3 gaps' 'gaps in the journal' 'rc=3 tail=anchored; fixture_check'
final 100 102; transcript 0 "$(retry 9 3099 8 8)" "$(cap 98 102 97 97)"
fixture 4 'not the final 100' 'a last sample that is not the final journal' 'rc=3 tail=anchored; fixture_check'
final 100 102; transcript 0 "$(retry 9 3099 8 8)" "$(retry 100 102 99 99)" 'way-auditlog: VERIFIED'
fixture 0 '' 'VERIFIED with the fixture held is left to the product verdict' 'rc=0 tail=anchored; fixture_check'

# lag-verdict.sh
verdict() { # <want status> <want text> <name> <instance status> <console lines...>
    want=$1 text=$2 name=$3 status=$4; shift 4
    printf '%s\n' "$@" > "$SCRATCH/out"
    out=$(sh "$HERE/lag-verdict.sh" lag "$SCRATCH/out" "$status" --fixed RT3-4 'WAY-RT3-OPEN RT3-4 ' \
        'WAY-RT3-HELD RT3-4 ') && got=0 || got=$?
    case "$got:$out" in
    "$want:"*"$text"*) echo "lag-fixture-test: verdict, $name: $got as expected: $out" ;;
    *) bad "verdict, $name: expected $want with '$text', got $got: $out" ;;
    esac
}
verdict 1 'printed no verdict line' 'NOTRUN on a passing run (the integration step)' 0 \
    'WAY-RT3-NOTRUN RT3-4 no in-flight anchor at cap after 62s pending=38217 anchored=38218 exit=3' 'run-instance: PASS in 80s'
verdict 4 'FIXTURE NOT HELD' 'a fixture that did not hold' 1 'WAY-RT3-NOTHELD live lag pending: x' 'WAY-TEST exit=4'
verdict 1 'run-instance exited 1' 'a failed run' 1 'WAY-RT3-FAILED live lag cap: verifier exited 0 after 61s'
verdict 0 'PASS (WAY-RT3-HELD RT3-4' 'a held verdict' 0 'WAY-RT3-HELD RT3-4 clean collector lag' 'run-instance: PASS in 80s'
verdict 1 'REGRESSION: the fixed finding RT3-4 reproduced: WAY-RT3-OPEN RT3-4 x' 'the fixed RT3-4 open again' 0 \
    'WAY-RT3-OPEN RT3-4 x' 'run-instance: PASS in 80s'
printf '%s\n' 'WAY-RT3-OPEN RT3-2 x' > "$SCRATCH/out"
out=$(sh "$HERE/lag-verdict.sh" lag "$SCRATCH/out" 0 'WAY-RT3-OPEN RT3-2 ') && got=0 || got=$?
[ "$got:$out" = "0:way-redteam3 lag: PASS (WAY-RT3-OPEN RT3-2 x)" ] &&
    echo "lag-fixture-test: verdict, an OPEN line not named --fixed stays a verdict: 0 as expected: $out" ||
    bad "verdict, an OPEN line not named --fixed: got $got: $out"

# fixture_wait: a verifier that never reaches its cap (a stand-in that sleeps), bound reached.
sleep 1000 & stuck=$!
pids="$pids $stuck"
fixture 1 'WAY-RT3-FAILED test: product failure: the verifier did not stop by 72 s (its cap is 60 s)' \
    'a verifier that does not stop at its cap' "verify_pid=$stuck; t0=\$((\$(now_cs) - 7190)); fixture_wait"
# It is this shell's child: reaped by wait, which says how it ended (137: SIGKILL).
reaped=0; wait "$stuck" 2>/dev/null || reaped=$?
[ "$reaped" -eq 137 ] && echo 'lag-fixture-test: the stuck verifier was killed (SIGKILL)' ||
    bad "fixture_wait did not kill the stuck verifier (wait gave $reaped)"
verdict 1 'printed no verdict line' 'a verdict name that only begins like one' 0 'WAY-RT3-HELDX RT3-4 x'

if [ "${1:-}" = sim ]; then
    py=$(command -v python3)
    printf '#!%s -I\nimport os, runpy, sys\nsys.argv = ["sim", "verify"]\nrunpy.run_path(os.environ["SIM_HELPER"], run_name="__main__")\n' \
        "$py" > "$SCRATCH/way-auditlog"
    printf '#!/bin/sh\nexec python3 -I "$SIM_HELPER" "$@"\n' > "$SCRATCH/probe"
    chmod 755 "$SCRATCH/way-auditlog" "$SCRATCH/probe"
    for case in anchored:.03 in-flight:.02; do
        tail=${case%:*} pulse=${case#*:}
        dir=$SCRATCH/sim-$tail
        mkdir -p "$dir/r"
        export SIM=$dir SIM_HELPER=$HERE/lag-fixture-sim.py
        python3 -I "$SIM_HELPER" anchor & anchor_pid=$!
        sleep 1000 & tpm_pid=$!
        echo "$tpm_pid" > "$dir/tpm.pid"
        "$SCRATCH/probe" emit; sleep .05
        python3 -I "$SIM_HELPER" collector & collector_pid=$!
        pids="$pids $anchor_pid $tpm_pid $collector_pid"
        sleep .3
        kill -STOP "$collector_pid"
        "$SCRATCH/probe" many 3000
        out=$( (fixture_name="sim $tail" WAY_RESULTS=$dir/r log=$dir/audit.wal verify=$SCRATCH/way-auditlog
            probe=$SCRATCH/probe; . "$HERE/audit-lag-fixture.sh"
            fixture_run "$pulse" "$tail"; echo "rc=$rc elapsed=$elapsed") 2>&1) && got=0 || got=$?
        kill -CONT "$collector_pid" 2>/dev/null || :
        kill "$anchor_pid" "$tpm_pid" "$collector_pid" 2>/dev/null || :
        wait "$anchor_pid" "$tpm_pid" "$collector_pid" 2>/dev/null || :
        last=$(grep 'journal_seq=' "$dir/r/lagged.log" | tail -n 1)
        case "$got:$out" in
        0:*rc=3\ elapsed=6[0-2]*) echo "lag-fixture-test: sim $tail: $out; $(tail -n 1 "$dir/r/fixture.log"); cap: ${last#*journal_seq=}" ;;
        *) bad "sim $tail: $got: $out; $(tail -n 2 "$dir/r/fixture.log")" ;;
        esac
    done
fi

[ "$failures" -eq 0 ] || { echo "lag-fixture-test: FAILED ($failures)"; exit 1; }
echo 'lag-fixture-test: PASS'
