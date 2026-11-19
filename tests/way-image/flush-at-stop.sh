#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Test-only (tests/way-image/flush-at-stop.service): as the guest goes down, wait out the kernel
# log's rate-limiter window (kernel.printk_ratelimit, read here) and make one Linux-audit record:
# ask AppArmor to remove a profile named with this disk's token, which does not exist. AppArmor
# refuses (ENOENT), changes nothing, and audits the refusal (an AUDIT_APPARMOR_STATUS record,
# security/apparmor/policy.c), which kauditd copies to the kernel log through printk_ratelimit():
# a suppression earlier in the shutdown, or at the walk's last interaction, is then said in the
# log the walk judges. Only a process with CAP_MAC_ADMIN can make that record.
token=$(cat /var/lib/way-image-test/flush-token) || exit 0
window=$(cat /proc/sys/kernel/printk_ratelimit)
sleep "$window.3"
printf %s "way-walk-flush-$token" > /sys/kernel/security/apparmor/.remove 2>/dev/null
# Until kauditd has copied it to the kernel log, from where journald, still running (this unit
# stops before it), takes it; then until the journal holds it, and the journal is on the disk:
# the walk reads it from there after the power-off. Bounded (the unit's TimeoutStopSec=30); a
# record that never arrives is not made up here: the walk then finds none and fails.
# A wait that runs out says so on the console (the walk quotes it in its failure line); a
# healthy stop prints nothing.
say() { printf 'way-image-flush-at-stop: %s\n' "$*" > /dev/console 2>/dev/null; }
timeout 3 grep -m 1 -F -q "way-walk-flush-$token" /dev/kmsg ||
    say "TIMEOUT: the record way-walk-flush-$token did not reach the kernel log within 3 s"
n=0
until journalctl -k -b -q -o cat --no-pager 2>/dev/null | grep -F -q "way-walk-flush-$token"; do
    n=$((n + 1))
    [ "$n" -lt 40 ] || { say "TIMEOUT: the record way-walk-flush-$token is not in the journal after 10 s"; break; }
    sleep 0.25
done
journalctl --sync 2>/dev/null || say "the journal could not be synced"
exit 0
