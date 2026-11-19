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

# Prints the kernel record of type $1 that holds the text $2, waiting up to
# ten seconds for kauditd to print it; fails if it has not appeared by then.
find_record() {
	for i in 1 2 3 4 5 6 7 8 9 10; do
		found=$(dmesg | grep "type=$1 " | grep -F -- "$2")
		[ -n "$found" ] && { echo "$found"; return 0; }
		sleep 1
	done
	return 1
}

# A user-space audit message. AUDIT_USER_AVC is logged with auditing off,
# through the kernel log when no daemon listens. kauditd prints records under
# the kernel's printk rate limit (a burst of ten per five seconds), so a busy
# boot can drop one copy: a record that has not appeared after ten seconds is
# sent once more, and the check fails only if neither copy appears.
marker="way-lsmorder-$mode-$(cut -c1-8 /proc/sys/kernel/random/uuid)"
/way/audit_probe avc "$marker" || bad "user_avc_sent"
if ! record=$(find_record 1107 "msg='$marker'"); then
	note "no AUDIT_USER_AVC record after 10 s; sending it once more"
	/way/audit_probe avc "$marker" || bad "user_avc_sent_again"
	record=$(find_record 1107 "msg='$marker'") || record=
fi
echo "WAY-LSMORDER record ${record:-none}"
case "$record" in
*" subj=unconfined "*) ok "user_avc_has_apparmor_subject" ;;
*) bad "user_avc_has_apparmor_subject" ;;
esac

# The signal information an audit daemon asks for after a signal. The probe
# also checks that the reply names its own pid and exits 1 if not.
if out=$(/way/audit_probe siginfo); then status=0; else status=$?; fi
echo "WAY-LSMORDER $out (exit $status)"
case "$status $out" in
"0 "*" ctx=unconfined") ok "signal_info_has_apparmor_subject" ;;
*) bad "signal_info_has_apparmor_subject" ;;
esac

# An object context: the OBJ_PID record of a child killed under one rule.
# AppArmor labels the object but does not announce itself as a provider of
# object contexts, so the kernel asks the first module with the hook: only
# the order gets this one right. With bpf ahead, the record would lose obj=
# and log an error, so bpffirst switches auditing on and off and kills no one.
# Switching auditing off again is a configuration change, and the kernel
# refuses one whose record cannot carry the subject.
probe=objpid
[ "$mode" = bpffirst ] && probe=config
if out=$(/way/audit_probe "$probe"); then
	ok "audit_config_changes_are_allowed"
else
	bad "audit_config_changes_are_allowed"
fi
echo "$out" | sed 's/^/WAY-LSMORDER /'
if [ "$probe" = objpid ]; then
	# The same settle and one repeat as for the user message above.
	child=$(echo "$out" | sed -n 's/.* killed //p')
	if [ -z "$child" ] || ! record=$(find_record 1318 " opid=$child "); then
		note "no OBJ_PID record after 10 s; killing once more"
		out=$(/way/audit_probe objpid) || bad "audit_config_changes_are_allowed_again"
		echo "$out" | sed 's/^/WAY-LSMORDER /'
		child=$(echo "$out" | sed -n 's/.* killed //p')
		record=
		[ -n "$child" ] && { record=$(find_record 1318 " opid=$child ") || record=; }
	fi
	echo "WAY-LSMORDER record ${record:-none}"
	case "$record" in
	*" obj=unconfined "*) ok "obj_pid_has_apparmor_object" ;;
	*) bad "obj_pid_has_apparmor_object" ;;
	esac
else
	note "obj_pid not probed: with bpf ahead of apparmor it needs the order"
fi

# The kernel's own complaint, at error priority, for any of the above.
errors=$(dmesg | grep -E 'audit: error in audit_log_|audit_panic: [0-9]+ callbacks suppressed')
if [ -z "$errors" ]; then
	ok "no_audit_context_errors"
else
	echo "$errors" | head -5 | sed 's/^/WAY-LSMORDER kernel /'
	bad "no_audit_context_errors: $(echo "$errors" | wc -l) lines"
fi

echo "WAY-LSMORDER $failed failed"
[ "$failed" -eq 0 ]
