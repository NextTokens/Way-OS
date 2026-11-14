#!/bin/sh
# Executed only inside the project QEMU guest.
set -eu
cd /way
mount -t cgroup2 none /sys/fs/cgroup
mount -t tracefs tracefs /sys/kernel/tracing
if ! grep -q 'way.hook.measure' /proc/cmdline; then
    ./hook_guest engine-absent
fi
insmod ./way_engine.ko allow_unverified=1
insmod ./way_decide.ko
if grep -q 'way.hook.measure' /proc/cmdline; then
    ./hook_guest bind
    ./hook_guest measure off 0 2
    insmod ./way_hook_oom.ko
    ./hook_guest measure on 0 2
    rmmod way_hook_oom
    for pass in 1 2 3 4 5 6 7 8 9 10; do
        case "$pass" in
            1|3|5|7|9)
                ./hook_guest measure off "$pass" 8
                insmod ./way_hook_oom.ko
                ./hook_guest measure on "$pass" 8
                rmmod way_hook_oom
                ;;
            *)
                insmod ./way_hook_oom.ko
                ./hook_guest measure on "$pass" 8
                rmmod way_hook_oom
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
