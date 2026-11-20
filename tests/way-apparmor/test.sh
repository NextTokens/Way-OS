#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs inside the small guest as root (tools/guest/init), on the apparmor-test kernel.
# A profile with a 30000-entry permission table (a 1.56 MB table, order 9 when it must be
# contiguous) is loaded while the kernel's fault injection fails every page request of order 4
# or more of the loading task: memory that has no free contiguous block, every time. The kernel
# must load the profile anyway, replace it and remove it, and say nothing about it but the
# usual profile records. Before the fix it refused the load with -ENOMEM ("failed to unpack -
# perms"), as it did by luck of fragmentation in a 2 GiB guest installing a desktop.
# A broken profile with the same table under the same injection is then refused as broken, not
# for memory: the table's error-path free runs on memory from the fallback. One
# "WAY-APPARMOR ok|FAILED <name>" line per check.
set -u
A=/sys/kernel/security/apparmor
F=/sys/kernel/debug/fail_page_alloc
ENTRIES=30000
failed=0
ok() { echo "WAY-APPARMOR ok $*"; }
bad() { echo "WAY-APPARMOR FAILED $*"; failed=$((failed + 1)); }
listed() { grep -q "^$1 (" "$A/profiles"; }

# The kernel's records of profile $1, once one holds the text $2 (kauditd prints them a moment
# after the write); fails after ten seconds without one.
records() {
	for i in 1 2 3 4 5 6 7 8 9 10; do
		found=$(dmesg | grep 'apparmor="STATUS"' | grep -F "name=\"$1\"")
		echo "$found" | grep -q -F -- "$2" && { echo "$found"; return 0; }
		sleep 1
	done
	[ -n "$found" ] && echo "$found"
	return 1
}

case ",$(cat /sys/kernel/security/lsm 2>/dev/null)," in
*,apparmor,*) ok "apparmor_is_on" ;;
*) bad "apparmor_is_on: $(cat /sys/kernel/security/lsm 2>&1)"; exit 1 ;;
esac
[ -w "$A/.replace" ] || { bad "policy_interface: no $A/.replace"; exit 1; }
[ -d "$F" ] || { bad "fault_injection: no $F (not the apparmor-test kernel)"; exit 1; }

# Control: without injection the same profile loads, so a refusal below is the allocation.
if out=$(/way/aa_perms load "$ENTRIES" way-aaperms-control); then
	ok "control_loads_without_injection: $out"
else
	bad "control_loads_without_injection: $out"
fi
listed way-aaperms-control && ok "control_is_listed" || bad "control_is_listed"
/way/aa_perms remove way-aaperms-control > /dev/null || bad "control_removed"

# Every page request of order 4 (64 KiB) or more of the marked task fails, also those that
# may sleep and reclaim; the stack of each failure that is not asked to be quiet is printed.
echo Y > "$F/task-filter"
echo N > "$F/ignore-gfp-wait"
echo N > "$F/ignore-gfp-highmem"
echo 4 > "$F/min-order"
echo 0 > "$F/space"
echo 1 > "$F/interval"
echo 1000000 > "$F/times"
echo 2 > "$F/verbose"
echo 100 > "$F/probability"
echo "WAY-APPARMOR note fail_page_alloc: min-order=$(cat "$F/min-order") probability=$(cat "$F/probability") task-filter=$(cat "$F/task-filter") ignore-gfp-wait=$(cat "$F/ignore-gfp-wait")"

# The replacement has one entry more, so the kernel replaces the loaded profile (and frees its
# table) instead of skipping a profile that is the same as the current one.
for step in load replace; do
	entries=$ENTRIES
	[ "$step" = replace ] && entries=$((ENTRIES + 1))
	if out=$(/way/aa_perms load "$entries" way-aaperms-table inject); then
		ok "${step}_without_a_contiguous_block: $(echo $out)"
	else
		bad "${step}_without_a_contiguous_block: $(echo $out)"
		rec=$(records way-aaperms-table error=); [ -n "$rec" ] && echo "$rec" | sed 's/^/WAY-APPARMOR record /'
		# Why it was refused: a kernel without the fallback gives exactly this error and record.
		case "$out" in
		*"errno=12 "*) echo "$rec" | grep -q 'info="failed to unpack - perms" error=-12' &&
			bad "${step}_refused_by_the_missing_fallback: errno 12 and the record \"failed to unpack - perms\" error=-12" ||
			bad "${step}_refused_otherwise: errno 12 without the unpack record" ;;
		*) bad "${step}_refused_otherwise: $(echo $out)" ;;
		esac
	fi
	case "$out" in
	*"injected=0"*) bad "${step}_met_the_injection: no request was failed" ;;
	*injected=*) ok "${step}_met_the_injection" ;;
	esac
	listed way-aaperms-table && ok "${step}_is_listed" || bad "${step}_is_listed"
done
# A broken profile with the same large table, under the same injection: the kernel allocates
# the table from the fallback, finds the profile ends in its middle, frees the table on the error
# path (the changed kvfree, on memory that is not from the slab) and refuses it as broken
# (-EPROTO). A kernel without the fallback refuses it with -ENOMEM before it reads an entry.
if out=$(/way/aa_perms broken "$ENTRIES" way-aaperms-broken inject); then
	bad "broken_is_refused: accepted: $(echo $out)"
else
	case "$out" in
	*"errno=71 "*) ok "broken_is_refused_as_broken: $(echo $out)" ;;
	*) bad "broken_is_refused_as_broken: $(echo $out)" ;;
	esac
fi
case "$out" in
*"injected=0"*) bad "broken_met_the_injection: no request was failed" ;;
*injected=*) ok "broken_met_the_injection" ;;
esac
if rec=$(records way-aaperms-broken error=); then
	echo "$rec" | sed 's/^/WAY-APPARMOR record /'
	echo "$rec" | grep -q 'info="failed to unpack - perms" error=-71' &&
		ok "broken_record_says_protocol_error" || bad "broken_record_says_protocol_error"
else
	bad "broken_record: none for way-aaperms-broken"
fi
listed way-aaperms-broken && bad "broken_is_not_listed" || ok "broken_is_not_listed"
echo 0 > "$F/probability"
if listed way-aaperms-table; then
	if out=$(/way/aa_perms remove way-aaperms-table); then
		ok "removed: $out"
	else
		bad "removed: $out"
	fi
	listed way-aaperms-table && bad "removed_is_gone" || ok "removed_is_gone"
fi

# The kernel's own records: each load, replace and remove of the table's profile, no error.
if rec=$(records way-aaperms-table profile_remove); then
	echo "$rec" | sed 's/^/WAY-APPARMOR record /'
	if echo "$rec" | grep -q -e ' error=' -e 'skipping'; then
		bad "records_have_no_error"
	else
		ok "records_have_no_error"
	fi
	for op in profile_load profile_replace profile_remove; do
		echo "$rec" | grep -q "operation=\"$op\"" && ok "record_$op" || bad "record_$op"
	done
else
	bad "records: none for way-aaperms-table"
fi

echo "WAY-APPARMOR checks failed=$failed"
[ "$failed" -eq 0 ]
