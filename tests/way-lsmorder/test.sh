#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs inside the guest as root (tools/guest/init). Judges, from outside the
# kernel, the lookups that take their answer from the first module in the LSM
# order: the order itself, /proc/self/attr/current, the subject of a
# user-space audit message and of AUDIT_SIGNAL_INFO, the object of an OBJ_PID
# record, and the kernel log's "error in audit_log_*" lines. One
# "WAY-LSMORDER ok|FAILED|note" line each. The order is the fix for all of
# them; the kernel's audit code also asks the subject's module by its ID,
# which mode bpffirst checks on its own.
set -u
mode=$(cat /way/mode)
expected=$(cat /way/expected-order)
failed=0
ok() { echo "WAY-LSMORDER ok $*"; }
bad() { echo "WAY-LSMORDER FAILED $*"; failed=$((failed + 1)); }
note() { echo "WAY-LSMORDER note $*"; }

echo "WAY-LSMORDER mode $mode"
order=$(cat /sys/kernel/security/lsm)
echo "WAY-LSMORDER order $order"
if [ "$order" = "$expected" ]; then
	ok "lsm_order"
else
	bad "lsm_order: expected $expected"
fi

# The unnamed attribute file goes to the first module with getprocattr; the
# named one to AppArmor. AppArmor labels every task, unconfined included.
if cur=$(cat /proc/self/attr/current 2>&1); then :; else cur="error: $cur"; fi
echo "WAY-LSMORDER attr/current $cur"
if [ "$mode" = bpffirst ]; then
	note "attr/current with bpf ahead of apparmor: $cur"
elif [ "$cur" = unconfined ]; then
	ok "attr_current_is_apparmors"
else
	bad "attr_current_is_apparmors: $cur"
fi
if aa=$(cat /proc/self/attr/apparmor/current 2>&1) && [ "$aa" = unconfined ]; then
	ok "attr_apparmor_current"
else
	bad "attr_apparmor_current: $aa"
fi

# A user-space audit message. AUDIT_USER_AVC is logged with auditing off,
# through the kernel log when no daemon listens.
marker="way-lsmorder-$mode-$(cut -c1-8 /proc/sys/kernel/random/uuid)"
/way/audit_probe avc "$marker" || bad "user_avc_sent"
record=
for i in 1 2 3 4 5 6 7 8 9 10; do
	record=$(dmesg | grep "type=1107 " | grep -F "$marker")
	[ -n "$record" ] && break
	sleep 1
done
echo "WAY-LSMORDER record ${record:-none}"
case "$record" in
*" subj=unconfined "*) ok "user_avc_has_apparmor_subject" ;;
*) bad "user_avc_has_apparmor_subject" ;;
esac

# The signal information an audit daemon asks for after a signal.
out=$(/way/audit_probe siginfo)
echo "WAY-LSMORDER $out"
case "$out" in
*" ctx=unconfined") ok "signal_info_has_apparmor_subject" ;;
*) bad "signal_info_has_apparmor_subject" ;;
esac

# An object context: the OBJ_PID record of a child killed under one rule.
# AppArmor labels the object but does not announce itself as a provider of
# object contexts, so the kernel asks the first module with the hook: only
# the order gets this one right (bpffirst only reports it).
# Switching auditing off again is a configuration change, and the kernel
# refuses one whose record cannot carry the subject.
if out=$(/way/audit_probe objpid); then
	ok "audit_config_changes_are_allowed"
else
	bad "audit_config_changes_are_allowed"
fi
echo "$out" | sed 's/^/WAY-LSMORDER /'
child=$(echo "$out" | sed -n 's/.* killed //p')
record=
for i in 1 2 3 4 5 6 7 8 9 10; do
	record=$(dmesg | grep "type=1318 " | grep " opid=$child ")
	[ -n "$record" ] && break
	sleep 1
done
echo "WAY-LSMORDER record ${record:-none}"
case "$mode $record" in
bpffirst*) note "obj_pid with bpf ahead of apparmor: ${record:-none}" ;;
*" obj=unconfined "*) ok "obj_pid_has_apparmor_object" ;;
*) bad "obj_pid_has_apparmor_object" ;;
esac

# The kernel's own complaint, at error priority, for any of the above.
if [ "$mode" = bpffirst ]; then
	dmesg | grep 'audit: error in audit_log_obj_ctx' | head -3 |
		sed 's/^/WAY-LSMORDER note kernel /'
	errors=$(dmesg | grep -E 'audit: error in audit_log_subj_ctx')
else
	errors=$(dmesg | grep -E 'audit: error in audit_log_(subj|obj)_ctx|audit_panic: [0-9]+ callbacks suppressed')
fi
if [ -z "$errors" ]; then
	ok "no_audit_context_errors"
else
	echo "$errors" | head -5 | sed 's/^/WAY-LSMORDER kernel /'
	bad "no_audit_context_errors: $(echo "$errors" | wc -l) lines"
fi

echo "WAY-LSMORDER $failed failed"
[ "$failed" -eq 0 ]
