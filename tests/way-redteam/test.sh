#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest entry for the red-team suite. Packed into the initramfs as
# /way/test.sh and run as root by the guest's init; never runs on the host.
#
# Two batteries may share this payload:
#   ./rt       the rt battery (guest/rt_*.c, build-rt.sh)
#   ./redteam  the first battery (guest/redteam.c, build.sh)
# The setuid-root helper is the first battery's own program (it re-execs
# itself as "capagent"/"sleeper" with every capability; the Way module must
# still refuse the agent-forbidden operations). Fall back to the rt battery
# if only that one is packed.
cd /way || exit 1
mkdir -p /tmp

# A small pid space recycles numbers quickly for the identity attacks
# (this file exists only inside this throwaway guest).
if echo 30000 > /proc/sys/kernel/pid_max 2>/dev/null; then
	echo "WAY-RT ok pid_max lowered"
else
	echo "WAY-RT ok pid_max unchanged"
fi

# Modules in dependency order (there is no /etc/passwd here, so chown by
# number; the helper is root-owned 4755 either way).
if [ -x ./redteam ]; then
    cp /way/redteam /redteam-setuid
elif [ -x ./rt ]; then
    cp /way/rt /redteam-setuid
fi
chown 0:0 /redteam-setuid 2>/dev/null
chmod 4755 /redteam-setuid 2>/dev/null

# The engine's test-only switch opens the legacy user-buffer load on a store
# kernel; it exists only in dev builds that carry CONFIG_WAY_ENGINE_TEST
# (the unit's own dev fragments), and only in this disposable guest. Where
# the module has no such parameter the plain load stands and the rt battery
# verifies the seal instead. In engine mode (./rt-mode, from run-rt.sh engine)
# the hostile-model sweep is the point of the run, so the switch must apply.
if [ -e ./way_engine.ko ]; then
    if ! insmod ./way_engine.ko allow_unverified=1 2>/dev/null; then
        insmod ./way_engine.ko 2>/dev/null
    fi
    # A module without the parameter loads anyway ("unknown parameter ignored"),
    # so ask the loaded module whether the switch is on.
    if [ "$(cat /sys/module/way_engine/parameters/allow_unverified 2>/dev/null)" = Y ]; then
        echo "WAY-RT-MODULE way_engine allow_unverified=1 applied"
    elif [ "$(cat ./rt-mode 2>/dev/null)" = engine ]; then
        echo "WAY-RT FAILED engine mode: way_engine has no allow_unverified=1 switch on"
        exit 1
    fi
    if grep -q way_engine /proc/modules; then
        echo "WAY-RT-MODULE loaded way_engine"
    else
        echo "WAY-RT ok way_engine absent or already in"
    fi
fi
if [ -e ./way_engine_test.ko ]; then
    insmod ./way_engine_test.ko && echo "WAY-RT-MODULE loaded way_engine_test" \
	|| echo "WAY-RT ok way_engine_test absent or in"
fi
if [ -e ./way_decide.ko ]; then
    insmod ./way_decide.ko && echo "WAY-RT-MODULE loaded way_decide" \
	|| echo "WAY-RT ok way_decide absent or in"
fi
sync

status=0
# A test of the engine sweep's own judge names one group to fail (run-rt.sh,
# WL_RT_ENGINE_FAIL); the battery then stands a failing child in for it.
if [ -s ./rt-engine-fail ]; then
    RT_ENGINE_FAIL=$(cat ./rt-engine-fail)
    export RT_ENGINE_FAIL
fi
if [ -x ./rt ]; then
    ./rt all
    [ $? = 0 ] || status=1
fi
# The rt battery fills the consent core's eight sliding-minute issue accounts.
# Give them their documented minute before the first battery uses fresh uids;
# otherwise its fixture failures can masquerade as malformed-ioctl findings.
if [ -x ./rt ] && [ -x ./redteam ]; then
    sleep 61
fi
# The first battery's findings are the product of the run and do not fail it.
# Its FAILED lines do, and so does a battery that did not reach its last line
# (it prints that line itself; a crash on the way would leave no FAILED line).
if [ -x ./redteam ]; then
    ./redteam > /tmp/redteam.out 2>&1
    first=$?
    cat /tmp/redteam.out
    grep -q "WAY-REDTEAM FAILED" /tmp/redteam.out && status=1
    if [ "$first" != 0 ] || ! grep -q "^WAY-REDTEAM summary " /tmp/redteam.out; then
        echo "WAY-REDTEAM FAILED battery ended with status $first before its last line"
        status=1
    fi
fi

# The kernel log as the batteries left it. It is judged outside, by the list
# every guest is judged by (tools/judge-log.sh, through tools/run-vm.sh, which
# reads these lines and the print the init makes at the end): a list of its own
# here failed every run of the debug variant on "Call Trace:" alone, and would
# drift from the shared one.
echo "WAY-RT-KERNEL-BEGIN"
dmesg
echo "WAY-RT-KERNEL-END"

exit $status
