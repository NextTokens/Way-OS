#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The Debian base's pinned package indexes, proved in instances (docs/interfaces/way-instance.md,
# "The Debian base"). Every case but compare boots one instance: run each under the heavy lane,
# outermost (this script takes no lock itself):
#     flock local/locks/lane-heavy.lock sh tests/way-debpin/run.sh <case>
# Cases:
#   install <n>       the gate, then hello, jq and tree installed from the pinned snapshot
#                     (payloads/install), the disk kept as the layer debpin-<n>; the record
#                     (versions, .deb digests, index digests) is kept under <scratch>/install-<n>
#   compare <a> <b>   the records of two install runs: the same packages, versions and .deb
#                     digests, and the same indexes (digest, import, signed date, signer)
#   layer <n>         the gate payload on the layer debpin-<n>
#   gate              the gate payload on the base WL_INSTANCE_DIST names (default: the default
#                     base), as it is
#   control <name> [<layer>]
#                     one negative control (payloads/control: other-snapshot, other-key,
#                     security-missing, no-match, malformed, duplicate, abort, full-output,
#                     hangup, pipe, unpinned-exec, insecure-config, stray-release,
#                     stray-component: the run must fail with the step's line, and nothing may
#                     be installable afterwards; no-step, hidden-unpinned: the host's check must
#                     fail a run the guest calls clean),
#                     on the base disk or on a kept layer (debpin-<n>)
# Each case prints "way-debpin: <case>: PASS|FAIL ..." and adds it to <scratch>/summary.txt.
# install, layer and gate pass on their guest's own lines in a run folder of this boot
# (tools/instance/guest-lines.sh: the gate's checks, and install's keyring and install lines);
# a control must fail, on the line of the fault under test.
#   WL_DEBPIN_SCRATCH  scratch (default local/tmp/way-debpin-test); its folder name is the
#                      runs' suite word
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
HERE=$WL/tests/way-debpin
S=${WL_DEBPIN_SCRATCH:-$WL/local/tmp/way-debpin-test}
mkdir -p "$S"
[ $# -ge 1 ] || { sed -n '3,26p' "$0" >&2; exit 2; }
case=$*
verdict() {
    echo "way-debpin: $case: $*"
    printf '%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$case" "$*" >> "$S/summary.txt"
    case "$1" in PASS) exit 0 ;; *) exit "${verdict_exit:-1}" ;; esac
}
# The gate payload's own lines (tools/instance/payloads/gate/run.sh): its first line, each check
# and the profile count, in order.
GATE_LINES='WAY-GATE os=.* kernel=.*-way\+
WAY-GATE ok kernel release ends in -way\+
WAY-GATE ok payload runs as root
WAY-GATE ok multi-user.target is active
WAY-GATE ok the default target is active
WAY-GATE ok AppArmor is enabled
WAY-GATE ok a module of this kernel loads by name
WAY-GATE ok the module is in /proc/modules after the load
WAY-GATE ok a built-in is known as such
WAY-GATE ok the results disk is writable
WAY-GATE profiles=[0-9]+'
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE="way-debpin: $case" INSTANCE_FAILED='WAY-GATE FAILED
WAY-DEBPIN FAILED
WAY-ARCHIVE FAILED'
# booted <payload folder> <out file> <guest lines> [VAR=value...]: one boot that passes on its
# guest's lines, the runner's output kept in the out file; sets run (its folder). A boot that does
# not pass is the case's FAIL (the helper says why).
booted() {
    payload=$1 output=$2 lines=$3
    shift 3
    rm -f "$output.console"
    status=0
    ( GUEST_LINES_OUT=$output
      instance_boot way-debpin "$payload" "$lines" "$@"
      printf '%s\n' "$instance_console" > "$output.console" ) || status=$?
    # The runner's own status when it failed, else the helper's refusal (1).
    [ "$status" -eq 0 ] || { verdict_exit=$status; verdict FAIL "the boot did not pass on its guest's lines (see $output)"; }
    run=$(sed -n '1s|/serial\.log$||p' "$output.console")
    [ -n "$run" ] || verdict FAIL "no run folder (see $output)"
    echo "way-debpin: run $run, passed on its guest's lines"
}
# instance <payload folder> <out file> [VAR=value...]: run it (a control, which must fail); sets
# status and run (its folder).
instance() {
    payload=$1 output=$2
    shift 2
    status=0
    env "$@" sh "$WL/tools/instance/run-instance.sh" "$payload" > "$output" 2>&1 || status=$?
    run=$(sed -n 's/^run-instance: FAIL (QEMU status [0-9]*), see \(.*\)\/serial\.log$/\1/p; s/^run-instance: PASS in [0-9]*s (\(.*\)\/serial\.log, results in .*)$/\1/p' "$output" | tail -n 1)
    echo "way-debpin: run $run, exit $status"
}
# taken <run> <file>...: the run's results folder and these files in it are its own regular
# files (no link the guest made on its results disk is followed).
taken() {
    from=$1
    shift
    [ -d "$from/results" ] && [ ! -L "$from/results" ] || verdict FAIL "the run's results are not a folder of its own"
    for file in "$@"; do
        [ -f "$from/results/$file" ] && [ ! -L "$from/results/$file" ] || verdict FAIL "results/$file is not a regular file of the run's own"
    done
}
# fresh <name>: an empty folder <scratch>/<name>, made anew.
fresh() {
    case "$1" in ""|*/*|.*) echo "way-debpin: bad folder name $1" >&2; exit 2 ;; esac
    rm -rf "${S:?}/${1:?}"
    mkdir -p "$S/$1"
}

case "$1" in
install)
    n=${2:?install <n>}
    fresh install
    cp "$HERE/payloads/install/run.sh" "$HERE/payloads/install/bases" "$HERE/payloads/install/packages" "$S/install/"
    cp "$WL/tools/instance/payloads/gate/run.sh" "$S/install/gate.sh"
    fresh "install-$n"
    booted "$S/install" "$S/install-$n/run.out" "$GATE_LINES
WAY-DEBPIN image-keyring dpkg-verify=clean
WAY-DEBPIN installed [0-9]+ packages" WL_INSTANCE_DIST=debian WL_INSTANCE_NET=1 WL_INSTANCE_COMMIT="debpin-$n"
    taken "$run" packages.txt archive-indexes.txt output.log
    for file in packages.txt archive-indexes.txt output.log; do
        cp "$run/results/$file" "$S/install-$n/"
    done
    cp "$run/archive-pin" "$S/install-$n/"
    printf '%s\n' "$run" > "$S/install-$n/run"
    grep -q '^WAY-DEBPIN installed ' "$run/results/output.log" || verdict FAIL "no install line"
    verdict PASS "$(grep '^WAY-DEBPIN installed ' "$run/results/output.log"), $(cat "$run/archive-pin")"
    ;;
compare)
    a=$S/install-${2:?compare <a> <b>} b=$S/install-${3:?compare <a> <b>}
    for file in packages.txt archive-indexes.txt; do
        [ -s "$a/$file" ] && [ -s "$b/$file" ] || verdict FAIL "no $file in both runs"
    done
    cmp -s "$a/packages.txt" "$b/packages.txt" ||
        verdict FAIL "the packages differ: $(diff "$a/packages.txt" "$b/packages.txt" | grep '^[<>]' | tr '\n' ' ')"
    cut -d' ' -f1-5 "$a/archive-indexes.txt" > "$S/compare-a"
    cut -d' ' -f1-5 "$b/archive-indexes.txt" > "$S/compare-b"
    cmp -s "$S/compare-a" "$S/compare-b" ||
        verdict FAIL "the indexes differ: $(diff "$S/compare-a" "$S/compare-b" | grep '^[<>]' | tr '\n' ' ')"
    verdict PASS "$(wc -l < "$a/packages.txt") packages with the same versions and .deb digests, $(wc -l < "$a/archive-indexes.txt") indexes alike"
    ;;
layer)
    n=${2:?layer <n>}
    fresh "layer-$n"
    booted "$WL/tools/instance/payloads/gate" "$S/layer-$n/run.out" "$GATE_LINES" WL_INSTANCE_DIST=debian WL_INSTANCE_BASE="debpin-$n"
    verdict PASS "the gate on the layer debpin-$n ($run)"
    ;;
gate)
    fresh "gate-${WL_INSTANCE_DIST:-debian}"
    booted "$WL/tools/instance/payloads/gate" "$S/gate-${WL_INSTANCE_DIST:-debian}/run.out" "$GATE_LINES"
    verdict PASS "the gate on ${WL_INSTANCE_DIST:-debian} ($(sed -n '$p' "$S/gate-${WL_INSTANCE_DIST:-debian}/run.out"))"
    ;;
control)
    name=${2:?control <name> [<layer>]}
    layer=${3:-}
    kind=step
    case "$name" in
    other-snapshot) want='^WAY-ARCHIVE FAILED index debian-security/trixie-security: fetched sha256 [0-9a-f]*, which matches no pin' ;;
    other-key) want='^WAY-ARCHIVE FAILED index debian/trixie-updates (under the key 5E04A1E3223A19A20706E20F9904613D4CCE68C6): APT refused it' ;;
    security-missing) want='^WAY-ARCHIVE FAILED index debian-security/trixie-security: pinned and not fetched' ;;
    no-match) want='^WAY-ARCHIVE FAILED index debian/trixie: fetched sha256 0584fba3[0-9a-f]*, which matches no pin (pinned f584fba3' ;;
    malformed) want="^WAY-ARCHIVE FAILED pin line 'index debian/trixie-updates [0-9a-f]*' is not 'index <archive>/<suite> <import time> <sha256>'" ;;
    duplicate) want='^WAY-ARCHIVE FAILED index debian/trixie is pinned twice' ;;
    abort) want='^WAY-ARCHIVE FAILED the step stopped before its end (exit status [1-9][0-9]*)' ;;
    full-output) want='^WAY-DEBPIN control full-output: the step ended with status [1-9][0-9]*, its output on /dev/full' ;;
    hangup) want='^WAY-ARCHIVE FAILED the step stopped before its end (exit status 129)' ;;
    pipe) want='^WAY-DEBPIN control pipe: the step ended with status [1-9][0-9]*, its output into a pipe closed after one line' ;;
    unpinned-exec) want='^WAY-DEBPIN control unpinned-exec: the step ended with status [1-9][0-9]*$' ;;
    insecure-config) want='^WAY-ARCHIVE FAILED an APT setting accepts unsigned or weakly signed archives (only a plainly false value passes): Acquire::AllowInsecureRepositories enable' ;;
    stray-release) want='^WAY-ARCHIVE FAILED list snapshot.debian.org_archive_debian_[0-9TZ]*_dists_trixie_Release: a Release file, not a signed index, was fetched' ;;
    stray-component) want='^WAY-ARCHIVE FAILED list snapshot.debian.org_archive_debian_[0-9TZ]*_dists_trixie_non-free_binary-amd64_Packages was fetched and belongs to no component (main)' ;;
    no-step) kind=host want='archive-pins: the run brought back no record of its indexes' ;;
    hidden-unpinned) kind=host want='archive-pins: the run used an unpinned snapshot (snapshot=20261101T000000Z)' ;;
    *) echo "way-debpin: no control named $name" >&2; exit 2 ;;
    esac
    case "$layer" in
    "") label=$name base=base ;;
    *[!a-z0-9-]*) echo "way-debpin: bad layer name $layer" >&2; exit 2 ;;
    *) label=$name-on-$layer base=$layer ;;
    esac
    fresh control
    cp "$HERE/payloads/control/run.sh" "$HERE/payloads/control/bases" "$S/control/"
    printf '%s\n' "$name" > "$S/control/control"
    fresh "control-$label"
    out=$S/control-$label/run.out
    instance "$S/control" "$out" WL_INSTANCE_DIST=debian WL_INSTANCE_NET=1 WL_INSTANCE_BASE="$base"
    [ -n "$run" ] || verdict FAIL "no run folder (see $out)"
    taken "$run" output.log
    cp "$run/results/output.log" "$S/control-$label/"
    printf '%s\n' "$run" > "$S/control-$label/run"
    [ "$status" -ne 0 ] || verdict FAIL "the run passed"
    # Nothing but the fault under test failed it: QEMU ended well, the kernel log's judge found
    # no splat and no warning, and no marker of the payload's own says something was left.
    ! grep -q -e 'QEMU ended with status' -e 'judge-log: [0-9]* splat lines' -e 'judge-log: [0-9]* warning lines' "$out" ||
        verdict FAIL "the run failed for another reason as well (see $out)"
    if [ "$kind" = step ]; then
        line=$(grep -m 1 -e "$want" "$run/results/output.log") || verdict FAIL "the run failed without the line it must fail with ($want)"
        grep -q '^WAY-KMSG-END .* status=[1-9][0-9]* ' "$out" || verdict FAIL "the hand-over did not report the step's status (see $out)"
        others=$(sed -n 's/^judge-boot: [^ ]*   marker: //p' "$out" | grep -v -e '^WAY-ARCHIVE FAILED ' -e '^WAY-TEST exit=[1-9][0-9]*$' || true)
        [ -z "$others" ] || verdict FAIL "markers that are not the step's: $others"
        gone=$(grep -m 1 '^WAY-DEBPIN withdrawn: ' "$run/results/output.log") ||
            verdict FAIL "the payload did not find everything withdrawn after the failure (see $run/results/output.log)"
        verdict PASS "failed with: $line; then $gone"
    fi
    # The host's check alone fails it: the guest's run was clean, its judge content.
    ! grep -q 'did not pass tools/judge-boot.sh' "$out" || verdict FAIL "the kernel log's judge failed the run too (see $out)"
    grep -q '^run-instance: the package indexes of this run are not the pinned ones' "$out" ||
        verdict FAIL "the host's check did not fail the run (see $out)"
    line=$(grep -m 1 -e "$want" "$out") || verdict FAIL "the host's check failed without the line it must fail with ($want)"
    verdict PASS "failed by the host with: $line"
    ;;
*)
    echo "way-debpin: no case named $1" >&2
    exit 2
    ;;
esac
