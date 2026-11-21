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
# for memory: the table's error-path free runs on memory from the fallback. Then the same for
# every other table of the loader whose size comes from the profile (the transition table, kept
# whole or cut down, the secmark rules, the tags' string and header tables, the extended-attribute
# names): each loads, is replaced and removed, or is refused as broken, under the same injection.
# One "WAY-APPARMOR ok|FAILED <name>" line per check.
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


# The other tables of the loader whose size comes from the profile, each 30000 entries (240 KB
# to 480 KB in the kernel, order 6 or 7 when contiguous), under the same injection. For each
# write: it met the injection, and the kernel printed neither the injection's line and stack nor
# an allocation failure (the injection prints for a request that may warn, as a contiguous one
# without a fallback; the fallback's first, contiguous try may not warn and its pages are of
# order 0, below the injected order).
echo 100 > "$F/probability"
TABLE=30000
# Every write below leaves one audit record, and the kernel prints them through the rate limit
# it shares with every caller of printk_ratelimit() (ten in five seconds): a second between
# writes keeps them all, so none is missing from the log and no suppression line is printed.
aa() {
	sleep 1
	/way/aa_perms "$@"
}
sleep 5
memlines() { dmesg | grep -c -e 'page allocation failure' -e 'FAULT_INJECTION: forcing a failure'; }
# One write of "aa_perms $*" under the injection, its output in $out; returns its status.
inject_write() {
	label=$1
	shift
	m0=$(memlines)
	out=$(aa "$@" inject)
	rc=$?
	m1=$(memlines)
	case "$out" in
	*"injected=0"*) bad "${label}_met_the_injection: no request was failed" ;;
	*injected=*) ok "${label}_met_the_injection" ;;
	*) bad "${label}_met_the_injection: no count ($(echo $out))" ;;
	esac
	if [ "$m1" -eq "$m0" ]; then
		ok "${label}_said_nothing_of_memory"
	else
		bad "${label}_said_nothing_of_memory: $((m1 - m0)) allocation-failure or injection lines"
	fi
	return $rc
}
# The info and error of the newest record of profile $1 that has an error.
answer() { records "$1" error= | tail -n 1 | grep -o 'info="[^"]*" error=-[0-9]*'; }

# A profile with table $1: a control loads without injection; under the injection it loads,
# is replaced by one with an entry more (the kernel frees the old profile's table), the same
# profile cut in the middle of that table is refused as broken (errno 71 and the record "$2"
# error=-71, its error path freeing the table), and it is removed; the kernel's records of it
# are a load, a replacement and a removal with no error. With $3 = nocut there is no cut case.
table_cases() {
	t=$1 info=$2 p=way-aa$1
	if out=$(aa with "$t" "$TABLE" "$p-control"); then
		ok "${t}_control_loads_without_injection: $(echo $out)"
	else
		bad "${t}_control_loads_without_injection: $(echo $out)"
	fi
	listed "$p-control" && ok "${t}_control_is_listed" || bad "${t}_control_is_listed"
	aa remove "$p-control" > /dev/null || bad "${t}_control_removed"
	for step in load replace; do
		n=$TABLE
		[ "$step" = replace ] && n=$((TABLE + 1))
		if inject_write "${t}_${step}" with "$t" "$n" "$p"; then
			ok "${t}_${step}_without_a_contiguous_block: $(echo $out)"
		else
			bad "${t}_${step}_without_a_contiguous_block: $(echo $out)"
			rec=$(answer "$p") && bad "${t}_${step}_refused_with_the_record: $rec"
		fi
		listed "$p" && ok "${t}_${step}_is_listed" || bad "${t}_${step}_is_listed"
	done
	if [ "${3:-}" != nocut ]; then
		if inject_write "${t}_cut" cut "$t" "$TABLE" "$p-cut"; then
			bad "${t}_cut_is_refused: accepted: $(echo $out)"
		else
			case "$out" in
			*"errno=71 "*) ok "${t}_cut_is_refused_as_broken: $(echo $out)" ;;
			*) bad "${t}_cut_is_refused_as_broken: $(echo $out)" ;;
			esac
		fi
		if rec=$(answer "$p-cut"); then
			[ "$rec" = "info=\"$info\" error=-71" ] &&
				ok "${t}_cut_record_says_protocol_error: $rec" ||
				bad "${t}_cut_record_says_protocol_error: $rec"
		else
			bad "${t}_cut_record: none for $p-cut"
		fi
		listed "$p-cut" && bad "${t}_cut_is_not_listed" || ok "${t}_cut_is_not_listed"
	fi
	if out=$(aa remove "$p"); then
		ok "${t}_removed: $out"
	else
		bad "${t}_removed: $out"
	fi
	listed "$p" && bad "${t}_removed_is_gone" || ok "${t}_removed_is_gone"
	if rec=$(records "$p" profile_remove); then
		if echo "$rec" | grep -q -e ' error=' -e 'skipping'; then
			echo "$rec" | sed 's/^/WAY-APPARMOR record /'
			bad "${t}_records_have_no_error"
		else
			ok "${t}_records_have_no_error"
		fi
		for op in profile_load profile_replace profile_remove; do
			echo "$rec" | grep -q "operation=\"$op\"" && ok "${t}_record_$op" || bad "${t}_record_$op"
		done
	else
		bad "${t}_records: none for $p"
	fi
}

# The transition table of the file rules, which no permission names: the kernel keeps it
# until it has checked the permissions, then frees it.
table_cases xtable "failed to unpack profile transition table"
# The same table whole, its middle entry one that the kernel's check of an entry refuses after it
# has copied the entry (it starts with a space): refused as broken; the error path frees that
# copy with the table and the entries before it. A wrong free shows as a splat; a copy left
# unfreed does not show here (the variant has no leak detector).
if inject_write xtable_reject reject xtable "$TABLE" way-aaxtable-reject; then
	bad "xtable_reject_is_refused: accepted: $(echo $out)"
else
	case "$out" in
	*"errno=71 "*) ok "xtable_reject_is_refused_as_broken: $(echo $out)" ;;
	*) bad "xtable_reject_is_refused_as_broken: $(echo $out)" ;;
	esac
fi
rec=$(answer way-aaxtable-reject)
[ "$rec" = 'info="failed to unpack profile transition table" error=-71' ] &&
	ok "xtable_reject_record_says_protocol_error: $rec" ||
	bad "xtable_reject_record_says_protocol_error: $rec"
listed way-aaxtable-reject && bad "xtable_reject_is_not_listed" || ok "xtable_reject_is_not_listed"
# The same table with its entry 15000 named by the first permission: the kernel cuts it down to
# 15001 entries (a second table, 240 KB, order 6) and frees the first; the replacement frees the
# loaded profile's cut-down table, the removal the replacement's.
table_cases xtable-used "" nocut
# The secmark rules of the profile.
table_cases secmark "failed to unpack profile secmark rules"

# The tags of the file rules: a string table and a header table of 30000 entries each, and one
# tag set. Under the injection the kernel must give the answer it gives without it (the control),
# whatever that is; a profile cut in the middle of the header table is refused as broken, the
# header table freed on its error path and the string table with the tags.
if out=$(aa with tags "$TABLE" way-aatags-control); then
	ctl=accepted
else
	ctl="$(echo "$out" | grep -o 'errno=[0-9]*') $(answer way-aatags-control)"
fi
echo "WAY-APPARMOR note tags_control: $ctl"
if inject_write tags_load with tags "$TABLE" way-aatags; then
	got=accepted
else
	got="$(echo "$out" | grep -o 'errno=[0-9]*') $(answer way-aatags)"
fi
[ "$got" = "$ctl" ] && ok "tags_load_answers_as_without_injection: $got" ||
	bad "tags_load_answers_as_without_injection: $got (control: $ctl)"
for p in way-aatags-control way-aatags; do
	listed "$p" && { aa remove "$p" > /dev/null || bad "tags_removed: $p"; }
done
if inject_write tags_cut cut tags "$TABLE" way-aatags-cut; then
	bad "tags_cut_is_refused: accepted: $(echo $out)"
else
	case "$out" in
	*"errno=71 "*) ok "tags_cut_is_refused_as_broken: $(echo $out)" ;;
	*) bad "tags_cut_is_refused_as_broken: $(echo $out)" ;;
	esac
fi
rec=$(answer way-aatags-cut)
[ "$rec" = 'info="failed to unpack profile tag.headers" error=-71' ] &&
	ok "tags_cut_record_says_protocol_error: $rec" || bad "tags_cut_record_says_protocol_error: $rec"
listed way-aatags-cut && bad "tags_cut_is_not_listed" || ok "tags_cut_is_not_listed"

# The attachment's extended-attribute names, last: a kernel that counts the names before it has
# their array dereferences the missing array when that allocation fails, and the dev kernel
# panics on the oops.
table_cases xattrs "failed to unpack profile xattrs"
echo 0 > "$F/probability"

echo "WAY-APPARMOR checks failed=$failed"
[ "$failed" -eq 0 ]
