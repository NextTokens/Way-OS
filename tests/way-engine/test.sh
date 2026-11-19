#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest side of the small-model engine tests. Packed into the guest as
# /way/test.sh by tests/way-engine/run.sh and run there as root by the guest's
# init; it never runs on the machine that hosts development.
#
# /way/mode is "test" for the functional tests or "measure" for the timing and
# the harm measurement.

cd /way || exit 2
mode=$(cat mode 2>/dev/null || echo test)
fail=0

log_lines() { dmesg | wc -l; }

# With the model store in the kernel, the engine refuses models handed over in
# a user buffer, as a product must. These tests load their fixtures that way,
# so on a test kernel (CONFIG_WAY_ENGINE_TEST) the engine is loaded with its
# test-only allow_unverified switch. Without the store the switch does not
# exist, the parameter is refused, and the engine is loaded plainly.
load_engine() {
    insmod /lib/modules/way_engine.ko allow_unverified=1 "$@" 2>/dev/null ||
        insmod /lib/modules/way_engine.ko "$@"
}

# Load the engine again with another slice length (0: no reschedule points).
reload() {
    rmmod way_engine_test && rmmod way_engine &&
        load_engine "slice=$1" &&
        insmod /lib/modules/way_engine_test.ko && return 0
    echo "WAY-ENGINE FAILED reload with slice=$1"
    fail=1
    return 1
}

# The whole functional test, during which the kernel must stay quiet: a
# refused model or a misused call is an error code, not a message. New
# messages may only be informational ones from elsewhere in the kernel (it
# notes, for one, each new record of stack use by any task); none may be a
# warning or worse, and none may come from the engine.
functional() {
    before=$(log_lines)
    ./engine_test models || fail=1
    new=$(($(log_lines) - before))
    noise=0
    if [ "$new" -gt 0 ]; then
        noise=$(dmesg -r | tail -n "$new" | grep -c -E -i '^<[0-4]>|way[-_]engine')
    fi
    echo "WAY-ENGINE kernel-log new_lines=$new warnings_or_engine_lines=$noise"
    if [ "$noise" -ne 0 ]; then
        dmesg -r | tail -n "$new"
        echo "WAY-ENGINE FAILED the kernel complained during the test"
        fail=1
    fi
}

run_tests() {
    [ -c /dev/way-engine ] || { echo "WAY-ENGINE FAILED no /dev/way-engine"; return 1; }

    functional

    # The module cannot go away while a file of its device is open.
    rmmod way_engine_test || fail=1
    exec 3<>/dev/way-engine
    if rmmod way_engine 2>/dev/null; then
        echo "WAY-ENGINE FAILED the module unloaded while its device was open"
        fail=1
    fi
    exec 3>&-
    rmmod way_engine || fail=1
    load_engine slice=0 || fail=1
    insmod /lib/modules/way_engine_test.ko || fail=1

    # The same answers without reschedule points, and with one after every
    # single multiply-accumulate.
    functional
    reload 1 && functional
    reload 4096
}

harm() {
    ./engine_harm models "$1" "$2" "$3" "$seconds" || fail=1
}

run_measurements() {
    passes=$(cat passes)
    seconds=$(cat seconds)
    models="sched-trained mlp-3840 mlp-100k mlp-1m-w8 mlp-1m mlp-4m mlp-8m mlp-16m-w8"

    echo "WAY-MEASURE cpus=$(nproc) passes=$passes seconds=$seconds preempt=$(cat /sys/kernel/debug/sched/preempt 2>/dev/null)"

    for slice in 4096 0; do
        reload "$slice" || return 1
        ./engine_bench models sched-trained sched-trained:8 sched-trained:256 sectel \
            mlp-3840 mlp-100k mlp-1m-w8 mlp-1m mlp-4m mlp-8m mlp-16m-w8 || fail=1
    done

    pass=1
    while [ "$pass" -le "$passes" ]; do
        for slice in 4096 0; do
            reload "$slice" || return 1
            for policy in other fifo; do
                echo "WAY-HARM-PASS pass=$pass slice=$slice policy=$policy"
                harm sched-trained idle "$policy"
                harm sched-trained spin "$policy"
                for model in $models; do
                    harm "$model" engine "$policy"
                done
                harm sched-trained idle "$policy"
            done
        done
        pass=$((pass + 1))
    done

    # How the slice length trades wake-up lateness against throughput, on
    # the largest model and an ordinary measuring task.
    for slice in 256 1024 4096 16384 65536 262144 1048576 0; do
        reload "$slice" || return 1
        echo "WAY-HARM-PASS pass=sweep slice=$slice policy=other"
        harm mlp-4m engine other
        ./engine_bench models mlp-4m || fail=1
    done
    reload 4096
}

# The guest's init loaded the modules without parameters: load the engine again
# the way these tests need it.
rmmod way_engine_test 2>/dev/null
rmmod way_engine 2>/dev/null
load_engine || fail=1
insmod /lib/modules/way_engine_test.ko || fail=1

case "$mode" in
test) run_tests || fail=1 ;;
measure) run_measurements || fail=1 ;;
*) echo "WAY-ENGINE FAILED unknown mode $mode"; fail=1 ;;
esac

# Whatever ran, the kernel must not have complained.
trouble='BUG:|WARNING:|Oops:|Call Trace:|RIP: 0010|detected stall|blocked for more than|lockup|panicked at'
if dmesg | grep -E "$trouble" >/dev/null; then
    dmesg | grep -E -A 20 "$trouble" | head -n 80
    echo "WAY-ENGINE FAILED the kernel log has a warning or worse"
    fail=1
fi

exit "$fail"
