#!/bin/sh
# Executed only inside the project QEMU guest.
set -eu
cd /way
mount -t cgroup2 none /sys/fs/cgroup
mount -t tracefs tracefs /sys/kernel/tracing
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
    pass=$1
    ops=$2
    insmod ./way_hook_oom.ko
    echo 1 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
    : > /sys/kernel/tracing/trace
    ./hook_guest measure on "$pass" "$ops"
    # The last post-OOM work item may finish after the workload returns.
    sleep 0.1
    count=$(grep -c 'way_hook_oom:' /sys/kernel/tracing/trace || true)
    [ "$count" -ge 1 ] && [ "$count" -le "$ops" ]
    printf 'WAY-HOOK-SHADOW pass=%s count=%s\n' "$pass" "$count"
    echo 0 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
    rmmod way_hook_oom
}
if grep -q 'way.hook.measure' /proc/cmdline; then
    ./hook_guest bind
    ./hook_guest measure off 0 2
    measure_on 0 2
    for pass in 1 2 3 4 5 6 7 8 9 10; do
        case "$pass" in
            1|3|5|7|9)
                ./hook_guest measure off "$pass" 8
                measure_on "$pass" 8
                ;;
            *)
                measure_on "$pass" 8
                ./hook_guest measure off "$pass" 8
                ;;
        esac
    done
    rmmod way_decide
    rmmod way_engine
    exit 0
fi
insmod ./way_hook_oom.ko
echo 1 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
./hook_guest
grep 'way_hook_oom:' /sys/kernel/tracing/trace > /tmp/way-hook-trace
[ -s /tmp/way-hook-trace ]
sed 's/^/WAY-HOOK-TRACE /' /tmp/way-hook-trace
echo 0 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable
rmmod way_hook_oom
rmmod way_decide
rmmod way_engine
