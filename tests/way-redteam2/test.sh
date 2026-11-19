#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest entry for the second red-team battery. Packed into the initramfs as
# /way/test.sh and run as root by the guest's init; never runs on the host.
cd /way || exit 1
mkdir -p /tmp

# Fixtures the probes need: tracefs and debugfs mounted, and the modules the
# red-team variant builds, in dependency order.
mkdir -p /sys/kernel/tracing /sys/kernel/debug
mount -t tracefs none /sys/kernel/tracing 2>/dev/null \
	&& echo "WAY-RT2 ok tracefs mounted" \
	|| echo "WAY-RT2 ok tracefs absent or mounted already"
mount -t debugfs none /sys/kernel/debug 2>/dev/null \
	&& echo "WAY-RT2 ok debugfs mounted" \
	|| echo "WAY-RT2 ok debugfs absent or mounted already"

for m in way_engine.ko way_engine_test.ko way_decide.ko; do
	[ -f "./$m" ] && insmod "./$m" 2>/dev/null \
		&& echo "WAY-RT2 ok loaded $m" || true
done
sync

status=0
# The groups run.sh was asked for, on one line; rt2 checks every name before it runs any.
RT2_GROUPS=all
[ -s ./rt2-groups ] && RT2_GROUPS=$(cat ./rt2-groups)
if [ -x ./rt2 ]; then
	# shellcheck disable=SC2086
	./rt2 $RT2_GROUPS
	[ $? = 0 ] || status=1
else
	echo "WAY-RT2-FAILED no rt2 binary in the payload"
	status=1
fi

echo "WAY-RT2-KERNEL-BEGIN"
dmesg > /tmp/rt2-dmesg.out
cat /tmp/rt2-dmesg.out
echo "WAY-RT2-KERNEL-END"
if grep -qE 'BUG:|Oops:|WARNING:|general protection fault|Call Trace:|RIP:|Kernel panic' /tmp/rt2-dmesg.out; then
	echo "WAY-RT2-FAILED kernel log is not clean"
	grep -nE 'BUG:|Oops:|WARNING:|general protection fault|Call Trace:|RIP:|Kernel panic' /tmp/rt2-dmesg.out
	status=1
fi

exit $status
