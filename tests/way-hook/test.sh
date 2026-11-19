#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Executed only inside the project QEMU guest.
set -eu
cd /way
mount -t cgroup2 none /sys/fs/cgroup
mount -t tracefs tracefs /sys/kernel/tracing
trace_dump() {
    if grep -q 'way.hook.trace' /proc/cmdline; then
        grep -E 'out_of_memory|oom_kill_process|way_hook_oom_work|way_decide_shadow|way_engine_model_run_until' /sys/kernel/tracing/trace |
            sed "s/^/WAY-HOOK-FTRACE mode=$1 pass=$2 /" || true
        sed "s/^/WAY-HOOK-PSI mode=$1 pass=$2 /" /proc/pressure/memory
    fi
}
if grep -q 'way.hook.trace' /proc/cmdline; then
    echo out_of_memory > /sys/kernel/tracing/set_graph_function
    echo 2 > /sys/kernel/tracing/max_graph_depth
    echo 1 > /sys/kernel/tracing/options/funcgraph-tail
    echo function_graph > /sys/kernel/tracing/current_tracer
fi
if ! grep -q 'way.hook.measure' /proc/cmdline; then
    if insmod ./way_hook_oom.ko 2>/dev/null; then
        echo 'WAY-HOOK FAILED: hook loaded without engine' >&2
        exit 1
    fi
    [ ! -d /sys/module/way_hook_oom ]
    ./hook_guest engine-absent
fi
insmod ./way_engine.ko allow_unverified=1
insmod ./way_decide.ko
measure_on() {
    mode=$1
    pass=$2
    ops=$3
    ./hook_guest "$([ "$mode" = on ] && echo bind || echo unbind)"
    insmod ./way_hook_oom.ko
    if grep -q 'way.hook.trace' /proc/cmdline; then
        echo way_hook_oom_work >> /sys/kernel/tracing/set_graph_function
    fi
    echo 1 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
    : > /sys/kernel/tracing/trace
    ./hook_guest measure "$mode" "$pass" "$ops"
    # The last post-OOM work item may finish after the workload returns.
    sleep 0.1
    count=$(grep -c 'way_hook_oom:' /sys/kernel/tracing/trace || true)
    [ "$count" -ge 1 ] && [ "$count" -le "$ops" ]
    printf 'WAY-HOOK-SHADOW mode=%s pass=%s count=%s\n' "$mode" "$pass" "$count"
    trace_dump "$mode" "$pass"
    echo 0 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
    if grep -q 'way.hook.trace' /proc/cmdline; then
        echo out_of_memory > /sys/kernel/tracing/set_graph_function
    fi
    rmmod way_hook_oom
}
if grep -q 'way.hook.measure' /proc/cmdline; then
    passes=$(sed -n 's/.*way.hook.passes=\([0-9]*\).*/\1/p' /proc/cmdline)
    passes=${passes:-10}
    printf 'WAY-HOOK-PASSES count=%s\n' "$passes"
    ./hook_guest measure off 0 2
    trace_dump off 0
    measure_on unbound 0 2
    measure_on on 0 2
    pass=1
    while [ "$pass" -le "$passes" ]; do
        case $((pass % 3)) in
            0)
                : > /sys/kernel/tracing/trace
                ./hook_guest measure off "$pass" 8
                trace_dump off "$pass"
                measure_on unbound "$pass" 8
                measure_on on "$pass" 8 ;;
            1)
                measure_on on "$pass" 8
                : > /sys/kernel/tracing/trace
                ./hook_guest measure off "$pass" 8
                trace_dump off "$pass"
                measure_on unbound "$pass" 8 ;;
            2)
                measure_on unbound "$pass" 8
                measure_on on "$pass" 8
                : > /sys/kernel/tracing/trace
                ./hook_guest measure off "$pass" 8
                trace_dump off "$pass" ;;
        esac
        pass=$((pass + 1))
    done
    rmmod way_decide
    rmmod way_engine
    exit 0
fi
insmod ./way_hook_oom.ko
echo 1 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
./hook_guest
# A fresh module makes the burst independent of the functional phases.
rmmod way_hook_oom
insmod ./way_hook_oom.ko
echo 1 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
: > /sys/kernel/tracing/trace
./hook_guest burst
sleep 0.1
grep 'way_hook_oom:' /sys/kernel/tracing/trace > /tmp/way-hook-burst-trace
[ -s /tmp/way-hook-burst-trace ]
sed 's/^/WAY-HOOK-BURST-TRACE /' /tmp/way-hook-burst-trace
echo 0 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
rmmod way_hook_oom
rmmod way_decide
rmmod way_engine
