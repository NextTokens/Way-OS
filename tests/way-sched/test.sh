#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# This file is guest-only. Never source or run it on the host.
set -eu
[ -d /way ] && grep -q 'way.sched_guest=1' /proc/cmdline || exit 2
cd /way
# Loaders linked dynamically (under a non-default tool root, tests/way-sched/build.sh) come
# with Debian's loader and libraries in /way/lib: the loader at the path they name, the
# libraries by LD_LIBRARY_PATH, so ./scx_* start as themselves (their own PIDs and names).
if [ -e /way/lib/ld-linux-x86-64.so.2 ]; then
    mkdir -p /lib64
    ln -sf /way/lib/ld-linux-x86-64.so.2 /lib64/ld-linux-x86-64.so.2
    LD_LIBRARY_PATH=/way/lib
    export LD_LIBRARY_PATH
fi
fail() { [ -z "${log:-}" ] || cat "$log"; echo "WAY-SCHED FAILED $*"; exit 1; }
loader=
cleanup() { if [ -n "$loader" ]; then kill -TERM "$loader" 2>/dev/null || true; wait "$loader" || true; fi; }
trap cleanup EXIT
state() { cat /sys/kernel/sched_ext/state; }
task_state() {
    actual=$(awk '$1=="ext.enabled" {print $3}' /proc/$$/sched)
    [ "$actual" = "$1" ] || fail "task ext.enabled=$actual wanted=$1"
    echo "WAY-TASK ext.enabled=$actual"
}
wait_state() {
    n=0
    while [ "$(state)" != "$1" ]; do
        n=$((n + 1))
        [ "$n" -le 100 ] || fail "state did not become $1"
        sleep 0.1
    done
}
start() {
    log=$1; expected=$2; shift 2
    "$@" > "$log" 2>&1 &
    loader=$!
    wait_state enabled
    [ "$(cat /sys/kernel/sched_ext/root/ops)" = "$expected" ] || fail 'wrong scheduler'
    task_state 1
    echo "WAY-SWITCH ops=$expected state=enabled"
}
stop() {
    kill -TERM "$loader"
    wait "$loader" || { cat "$log"; fail 'loader exit'; }
    loader=
    wait_state disabled
    task_state 0
    echo 'WAY-SWITCH state=disabled fair=restored'
}
workload() { ./workload "$1" "$2" "$3" || fail 'workload'; }
[ "$(state)" = disabled ] || fail 'initial state'
# sched_getscheduler remains SCHED_OTHER during a full switch, so sysfs is the
# authoritative check. Successful post-ejection work checks runnable recovery.
start /tmp/simple.log simple ./scx_simple
workload simple 0 1
stop
cat /tmp/simple.log
if [ "$(cat mode)" = test ]; then
    for invalid in '1 2 3' '1 2 3 4 5' '32768 0 0 0' '0 0 0 -32769' '1x 2 3 4' '999999999999999999999999999 0 0 0'; do
        printf '%s\n' "$invalid" > /tmp/invalid-weights
        if ./scx_way -w /tmp/invalid-weights > /tmp/invalid.log 2>&1; then fail 'invalid weights accepted'; fi
        [ "$(state)" = disabled ] || fail 'invalid weights attached'
    done
    echo 'WAY-WEIGHTS invalid inputs refused'
    for mode in shadow active rank reverse tied; do
        set -- ./scx_way
        case "$mode" in
        active) set -- "$@" -a ;;
        rank) echo '0 0 256 0' > /tmp/weights; set -- "$@" -w /tmp/weights ;;
        reverse) echo '0 0 -256 0' > /tmp/weights; set -- "$@" -w /tmp/weights ;;
        tied) echo '0 0 0 0' > /tmp/weights; set -- "$@" -w /tmp/weights ;;
        esac
        start "/tmp/$mode.log" way "$@"
        workload "$mode" 0 2
        stop
        cat "/tmp/$mode.log"
        awk -v mode="$mode" '
        /^WAY-SCHED mode=/ {
            for(i=1;i<=NF;i++) {
                split($i,a,"=");
                if(a[1]=="decisions") d=a[2]+0;
                if(a[1]=="chosen") c=a[2]+0;
                if(a[1]=="boosted") {split(a[2],b,","); boost=b[1]+b[2]+b[3]}
                if(a[1]=="enqueues") {split(a[2],e,","); seen=(e[1]>0 && e[2]>0 && e[3]>0)}
            }
        }
        END {exit !(d>0 && seen && (mode=="active" ? boost>0 : boost==0) &&
            ((mode!="rank" && mode!="tied") || c==0) && (mode!="reverse" || c==2))}' "/tmp/$mode.log" || fail "observations $mode"
    done
    for broken in error stall; do
        start "/tmp/$broken.log" way_broken ./scx_broken "$broken"
        # Keep pre-existing load alive through the ejection. No signal is sent
        # to the loader: only the kernel can make its exit loop finish.
        workload "contain-$broken" 0 5
        wait_state disabled
        wait "$loader" || { cat "$log"; fail "containment kind $broken"; }
        loader=
        grep '^WAY-CONTAIN ' "$log" || fail 'no ejection record'
        if [ "$broken" = stall ]; then
            # The kernel's own measure of the wait, printed as evidence only:
            # the watchdog runs as delayed work with no wall-time guarantee, so
            # a paused guest may report more than the nominal 1 to 1.5 s. The
            # gate is kind 1026 and the ejection above.
            waited=$(dmesg | sed -n \
                -e 's/.*sched_ext: way_broken: .* failed to run for \([0-9]*\.[0-9]*\)s$/\1/p' \
                -e 's/.*sched_ext: way_broken: watchdog failed to check in for \([0-9]*\.[0-9]*\)s$/\1/p' |
                tail -n 1)
            [ -n "$waited" ] || fail 'no stall report in the kernel log'
            echo "WAY-STALL caught=${waited}s watchdog=1000ms"
        fi
        task_state 0
        echo "WAY-SWITCH mode=$broken state=disabled fair=restored"
        workload "recovered-$broken" 0 1
    done
else
    passes=$(cat passes); seconds=$(cat seconds)
    case "$passes:$seconds" in *[!0-9:]*|0:*|*:0) fail 'measurement bounds' ;; esac
    [ "$passes" -le 20 ] && [ "$seconds" -le 30 ] || fail 'measurement bounds'
    pass=1
    while [ "$pass" -le "$passes" ]; do
        # Rotate order to reduce drift from sharing the development machine.
        case $((pass % 3)) in
        1) modes='default shadow active' ;;
        2) modes='shadow active default' ;;
        0) modes='active default shadow' ;;
        esac
        for mode in $modes; do
            if [ "$mode" != default ]; then
                set -- ./scx_way
                [ "$mode" != active ] || set -- "$@" -a
                start "/tmp/measure.log" way "$@"
            fi
            workload "$mode" "$pass" "$seconds"
            if [ "$mode" != default ]; then stop; cat /tmp/measure.log; fi
        done
        pass=$((pass + 1))
    done
fi
[ "$(state)" = disabled ] || fail 'final state'
# Expected sched_ext dumps are not kernel warnings/oopses.
if dmesg | grep -E 'BUG:|WARNING:|Oops:|Kernel panic'; then fail 'kernel diagnostic'; fi
echo 'WAY-SCHED all checks passed'
