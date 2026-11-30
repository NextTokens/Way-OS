#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The instance payload of tests/way-lsmorder (tests/way-lsmorder/instance.sh
# packs it as run.sh): runs as root in the Debian instance, after its boot,
# with the distribution's AppArmor policy loaded. A task under a real profile
# sends a user-space audit message; the record must carry the profile as its
# subject, and the kernel log of the whole boot (D-Bus mediation included)
# must hold no "error in audit_log_*" line.
set -u
here=$(dirname -- "$0" && echo .)
here=${here%?}; here=${here%?}
failed=0
skipped=0
ok() { echo "WAY-LSMORDER ok $*"; }
bad() { echo "WAY-LSMORDER FAILED $*"; failed=$((failed + 1)); }

expected=$(cat "$here/expected-order")
order=$(cat /sys/kernel/security/lsm)
echo "WAY-LSMORDER order $order"
if [ "$order" = "$expected" ]; then ok "lsm_order"; else bad "lsm_order: expected $expected"; fi
echo "WAY-LSMORDER cmdline $(cat /proc/cmdline)"

# A loaded profile that lets the probe run: unconfined mode, else complain mode.
profiles=/sys/kernel/security/apparmor/profiles
profile=$(sed -n 's/^\(.*\) (unconfined)$/\1/p' "$profiles" | head -n 1)
[ -n "$profile" ] || profile=$(sed -n 's/^\(.*\) (complain)$/\1/p' "$profiles" | head -n 1)
echo "WAY-LSMORDER profiles=$(wc -l < "$profiles") using=${profile:-none}"
[ -n "$profile" ] || bad "a profile in unconfined or complain mode is loaded"

cp "$here/audit_probe" /root/way-lsmorder-probe
chmod 755 /root/way-lsmorder-probe
label=$(aa-exec -p "$profile" -- cat /proc/self/attr/current 2>&1)
echo "WAY-LSMORDER attr/current under the profile: $label"
case "$label" in
"$profile"*) ok "attr_current_is_the_profile" ;;
*) bad "attr_current_is_the_profile" ;;
esac

# kauditd prints records under the kernel's shared printk rate limit; let a
# burst from the boot pass first.
sleep 6
marker="way-lsmorder-instance-$(cut -c1-8 /proc/sys/kernel/random/uuid)"
aa-exec -p "$profile" -- /root/way-lsmorder-probe avc "$marker" || bad "user_avc_sent"
record=
for i in 1 2 3 4 5 6 7 8 9 10; do
	record=$(dmesg | grep "type=1107 " | grep -F "$marker")
	[ -n "$record" ] && break
	sleep 1
done
if [ -z "$record" ]; then
	echo "WAY-LSMORDER note no AUDIT_USER_AVC record in the kernel log; asking the journal"
	record=$(journalctl -b _TRANSPORT=audit -o cat --grep "$marker" 2>/dev/null | head -n 1)
fi
echo "WAY-LSMORDER record ${record:-none}"
case "$record" in
*" subj=$profile"*) ok "user_avc_has_the_profile_as_subject" ;;
*) bad "user_avc_has_the_profile_as_subject" ;;
esac

if pidof auditd >/dev/null 2>&1; then
	echo "WAY-LSMORDER note auditd runs; AUDIT_SIGNAL_INFO is not probed"
	skipped=$((skipped + 1))
else
	# The probe also checks that the reply names its own pid, and exits 1 if not.
	if out=$(aa-exec -p "$profile" -- /root/way-lsmorder-probe siginfo); then status=0; else status=$?; fi
	echo "WAY-LSMORDER $out (exit $status)"
	case "$status $out" in
	"0 "*" ctx=$profile"*) ok "signal_info_has_the_profile" ;;
	*) bad "signal_info_has_the_profile" ;;
	esac
fi

if pidof auditd >/dev/null 2>&1; then
	echo "WAY-LSMORDER note auditd runs; OBJ_PID is not probed"
	skipped=$((skipped + 1))
else
	if out=$(aa-exec -p "$profile" -- /root/way-lsmorder-probe objpid); then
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
	case "$record" in
	*" obj=$profile"*) ok "obj_pid_has_the_profile" ;;
	*) bad "obj_pid_has_the_profile" ;;
	esac
fi

errors=$(dmesg | grep -E 'audit: error in audit_log_|audit_panic: [0-9]+ callbacks suppressed')
if [ -z "$errors" ]; then
	ok "no_audit_context_errors_in_the_boot"
else
	echo "$errors" | head -5 | sed 's/^/WAY-LSMORDER kernel /'
	bad "no_audit_context_errors_in_the_boot: $(echo "$errors" | wc -l) lines"
fi
# What else the distribution sent as AUDIT_USER_AVC during the boot (D-Bus).
echo "WAY-LSMORDER boot user-avc records: $(dmesg | grep -c 'type=1107 ')"
dmesg | grep 'type=1107 ' | grep -v -F "$marker" | head -3 | sed 's/^/WAY-LSMORDER boot /'
rm -f /root/way-lsmorder-probe
# Checks an audit daemon in the guest would have taken over count here, so a
# run that proved less says so in its last line.
echo "WAY-LSMORDER $failed failed, $skipped not probed"
[ "$failed" -eq 0 ]
