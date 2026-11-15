#!/bin/sh
# Guest entry for the red-team suite. Packed into the initramfs as
# /way/test.sh and run as root by the guest's init; never runs on the host.
#
# Two batteries may share this payload:
#   ./rt       the rt battery (guest/rt_*.c, build-rt.sh)
#   ./redteam  the first battery (guest/redteam.c, build.sh)
# The setuid-root helper lets an agent exec the battery itself and try to
# gain capabilities; the agent-forbidden operations must still be refused.
cd /way || exit 1
mkdir -p /tmp
# A small pid space recycles numbers quickly for the identity attacks
# (this file exists only inside this throwaway guest).
if echo 30000 > /proc/sys/kernel/pid_max 2>/dev/null; then
	echo "WAY-RT ok pid_max lowered"
else
	echo "WAY-RT ok pid_max unchanged"
fi

# The setuid-root helper is the first battery's own program (it re-execs
# itself as "capagent"/"sleeper" with every capability; the Way module must
# still refuse the agent-forbidden operations). Fall back to the rt battery
# if only that one is packed.
if [ -x ./redteam ]; then
    cp /way/redteam /redteam-setuid
elif [ -x ./rt ]; then
    cp /way/rt /redteam-setuid
fi
chown root:root /redteam-setuid 2>/dev/null
chmod 4755 /redteam-setuid 2>/dev/null
# The init script loads modules alphabetically, so way-decide.ko can come
# before its dependency way-engine.ko and fail once; load it again now.
if [ -e /lib/modules/way-decide.ko ]; then
    insmod /lib/modules/way-decide.ko 2>/dev/null && echo "WAY-RT note decide module loaded"
fi
sync

status=0
if [ -x ./rt ]; then
    ./rt all
    [ $? = 0 ] || status=1
fi
if [ -x ./redteam ]; then
    ./redteam
    [ $? = 0 ] || status=1
fi

echo "WAY-RT-KERNEL-BEGIN"
dmesg
echo "WAY-RT-KERNEL-END"
if dmesg | grep -qE 'BUG:|Oops:|WARNING:|panic|general protection fault|call trace|RIP:'; then
    echo "WAY-RT FAILED kernel log is not clean"
    status=1
fi

exit $status
