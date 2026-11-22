#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs inside the small guest as root (tools/guest/init), on the dev kernel. One case per boot,
# named on the kernel command line (way.ratelimit=<case>, set by run.sh with the limiter's
# values). The kernel log's rate limiter (printk_ratelimit_state, kernel/printk/printk.c) must
# be governed by its setting from the first record on: a burst given on the command line, or
# written to kernel.printk_ratelimit_burst, counts in the window already running, as if that
# window had opened with it; it never lets more through than the burst in force.
# The records are Linux-audit records of the test's own (guest/auditrec.c), which kauditd copies
# to the kernel log through printk_ratelimit(); a record the limiter suppresses has no copy.
# README.md has the table of cases. Each case checks that what it counts fell inside one window
# of the limiter: the boot cases the first one (opened during the boot, before the command
# line's values applied); the others a window they open themselves (fresh_window).
# One "WAY-RATELIMIT ok|FAILED <check>" line per check; a case whose flood the limiter must cut
# prints "WAY-RATELIMIT expect suppressed=<n>", the number the kernel's notice must give.
set -u
P=/proc/sys/kernel
B=$P/printk_ratelimit_burst
FLOOD=40
failed=0
ok() { echo "WAY-RATELIMIT ok $*"; }
bad() { echo "WAY-RATELIMIT FAILED $*"; failed=$((failed + 1)); }

case=$(sed -n 's/.*way\.ratelimit=\([a-z-]*\).*/\1/p' /proc/cmdline)
echo "WAY-RATELIMIT case $case: limiter $P/printk_ratelimit=$(cat $P/printk_ratelimit) printk_ratelimit_burst=$(cat $B)"

uptime_ms() { awk '{ printf "%d", $1 * 1000 }' /proc/uptime; }
# copies <prefix>: how many of this test's records with that prefix the kernel log holds.
copies() { dmesg | grep -c -E "msg='$1-[0-9]+'"; }
# audits: how many audit copies (kauditd's, "audit: type=N") the kernel log holds.
audits() { dmesg | grep -c -E '\] audit: type=[0-9]+ '; }
# settle: kauditd copies in its own time; wait until the log has not grown for a second.
settle() {
	last=-1
	for i in 1 2 3 4 5 6 7 8 9 10; do
		now=$(dmesg | wc -l)
		[ "$now" = "$last" ] && return 0
		last=$now
		sleep 1
	done
}
# flood <prefix> <count|<ms>ms> [<file> <value>]: the records, then settle; sets sent.
flood() {
	prefix=$1
	shift
	sent=$(/way/auditrec "$prefix" "$@" 2>/tmp/auditrec.err) ||
		{ bad "records_sent: $(cat /tmp/auditrec.err)"; exit 1; }
	sent=${sent#auditrec sent }
	settle
}
# setval <text> [<offset>]: one write to the burst; prints the helper's answer.
setval() { /way/setval $B "$@"; }
# burst_is <n> <check>
burst_is() {
	if [ "$(cat $B)" = "$1" ]; then ok "$2: the burst is $1"; else bad "$2: the burst is $(cat $B), not $1"; fi
}
# expect <n> <counted> <check>: the case's count must be exactly n.
expect() {
	if [ "$2" = "$1" ]; then ok "$3: $2"; else bad "$3: $2, not $1"; fi
}
# max0 <n>: n, or 0 when it is negative.
max0() { if [ "$1" -gt 0 ]; then echo "$1"; else echo 0; fi; }
# no_turnover: the window under test has not turned over: the kernel has said no suppression yet
# (it says it at the first call after a window with suppressions ends).
no_turnover() {
	n_notices=$(dmesg | grep -c 'callbacks suppressed')
	if [ "$n_notices" = 0 ]; then ok "no_turnover_during_the_test"; else bad "no_turnover_during_the_test: $n_notices notices already"; fi
}
# first_window: the boot's first audit copy came before the command line's values were applied
# (do_sysctl_args, just before the kernel runs init, init/main.c: "Run /init as init process"),
# so the window that holds it was opened before them. Sets before_values (the copies that window
# let through before then).
first_window() {
	dmesg > /tmp/log
	at_audit=$(grep -n -m 1 -E '\] audit: type=[0-9]+ ' /tmp/log | cut -d: -f1)
	at_init=$(grep -n -m 1 -F 'Run /init as init process' /tmp/log | cut -d: -f1)
	if [ -z "$at_audit" ] || [ -z "$at_init" ] || [ "$at_audit" -ge "$at_init" ]; then
		bad "first_window_opened_before_the_boot_values: audit copy at line ${at_audit:-none}, init at line ${at_init:-none}"
		exit 1
	fi
	before_values=$(head -n "$at_init" /tmp/log | grep -c -E '\] audit: type=[0-9]+ ')
	ok "first_window_opened_before_the_boot_values: $before_values copies before init"
}
# inside <since_ms> <interval_ms> <check>: the window under test began at since_ms or later and
# lasts interval_ms, so a test that ends before since_ms + interval_ms - 1000 ran inside it.
inside() {
	now_ms=$(uptime_ms)
	if [ "$now_ms" -lt $(($1 + $2 - 1000)) ]; then
		ok "$3: ${now_ms} ms of uptime, the window began at ${1} ms or later and lasts $(($2 / 1000)) s"
	else
		bad "$3: ${now_ms} ms of uptime, past ${1} ms + $(($2 / 1000)) s"
	fi
}
# values <interval> <burst>: the command line's values are in force.
values() {
	if [ "$(cat $P/printk_ratelimit)" = "$1" ] && [ "$(cat $B)" = "$2" ]; then
		ok "limiter_set: interval $1 s, burst $2"
	else
		bad "limiter_set: interval $(cat $P/printk_ratelimit) s, burst $(cat $B), not $1 and $2"
		exit 1
	fi
}
# fresh_window <interval>: a window of the test's own, at the default burst: the interval made
# 1 s, a wait of 2 s, then one record (the opener): the window that was running is over by
# then, so a window that runs from then on began at anchor or later, and the opener is in it.
# Then the case's interval. Sets anchor (uptime before the interval was shortened) and before
# (the audit copies in the new window before the case's flood: the opener's).
fresh_window() {
	at_anchor=$(audits)
	anchor=$(uptime_ms)
	echo 1 > $P/printk_ratelimit
	sleep 2
	/way/auditrec way-rl-open 1 > /dev/null 2>/tmp/auditrec.err ||
		{ bad "opener_sent: $(cat /tmp/auditrec.err)"; exit 1; }
	settle
	[ "$(copies way-rl-open)" = 1 ] || { bad "opener_copied: $(copies way-rl-open) copies"; exit 1; }
	echo "$1" > $P/printk_ratelimit
	before=$(($(audits) - at_anchor))
	ok "window_open: the opener's record is copied at burst $(cat $B), interval now $1 s, $before copies in the window"
}

case "$case" in
boot-allows)
	values 60 400
	first_window
	flood way-rl-boot-allows "$FLOOD"
	expect "$FLOOD" "$(copies way-rl-boot-allows)" all_copied
	# The first window began at 0 or later; the command line made it 60 s long before 5 s had passed.
	inside 0 60000 inside_the_first_window
	no_turnover
	;;
sysctl-allows)
	fresh_window 60
	echo 400 > $B
	burst_is 400 raised
	flood way-rl-sysctl-allows "$FLOOD"
	expect "$FLOOD" "$(copies way-rl-sysctl-allows)" all_copied
	inside "$anchor" 60000 inside_the_window
	no_turnover
	;;
boot-forbids)
	values 60 3
	first_window
	before=$(audits)
	flood way-rl-boot-forbids "$FLOOD"
	n=$(copies way-rl-boot-forbids)
	expect "$(max0 $((3 - before)))" "$n" flood_copied_burst_less_what_passed
	total=$(audits)
	bound=3
	[ "$before_values" -le 3 ] || bound=$before_values
	if [ "$total" -le "$bound" ]; then ok "window_holds_the_burst: $total audit copies in the first window, at most $bound"
	else bad "window_holds_the_burst: $total audit copies in the first window under a burst of 3 (at most $bound)"; fi
	inside 0 60000 inside_the_first_window
	no_turnover
	echo "WAY-RATELIMIT expect suppressed=$((FLOOD - n))"
	;;
sysctl-rewrite)
	fresh_window 60
	echo 3 > $B
	flood way-rl-sysctl-rewrite "$FLOOD" $B 3
	n=$(copies way-rl-sysctl-rewrite)
	expect "$(max0 $((3 - before)))" "$n" rewrite_grants_nothing
	inside "$anchor" 60000 inside_the_window
	no_turnover
	echo "WAY-RATELIMIT expect suppressed=$((FLOOD - n))"
	;;
sysctl-negative)
	fresh_window 60
	echo 7 > $B
	out=$(setval -1)
	case "$out" in
	"setval refused 22 "*) ok "negative_refused: $out" ;;
	*) bad "negative_refused: $out" ;;
	esac
	burst_is 7 negative_changes_nothing
	# The limiter is called again: a stored negative burst would make it warn (lib/ratelimit.c).
	flood way-rl-sysctl-negative 5
	expect 5 "$(copies way-rl-sysctl-negative)" still_governed_by_7
	inside "$anchor" 60000 inside_the_window
	;;
sysctl-noop)
	fresh_window 60
	echo 5 > $B
	out=$(setval '')
	if [ "$out" = "setval ok 0" ]; then ok "empty_write: $out"; else bad "empty_write: $out"; fi
	burst_is 5 empty_write_changes_nothing
	out=$(setval 400 1)
	case "$out" in "setval ok "*) ok "write_at_an_offset: $out" ;; *) bad "write_at_an_offset: $out" ;; esac
	burst_is 5 write_at_an_offset_changes_nothing
	rest=$(max0 $((5 - before)))
	if [ "$rest" -gt 0 ]; then
		flood way-rl-sysctl-noop "$rest"
		expect "$rest" "$(copies way-rl-sysctl-noop)" the_rest_of_the_burst_copied
	fi
	inside "$anchor" 60000 inside_the_window
	no_turnover
	;;
sysctl-lowraise)
	fresh_window 60
	echo 5 > $B
	flood way-rl-lowraise-a 10
	n1=$(copies way-rl-lowraise-a)
	expect "$(max0 $((5 - before)))" "$n1" first_flood_burst_less_what_passed
	echo 0 > $B
	echo 5 > $B
	burst_is 5 lowered_to_0_and_raised
	flood way-rl-lowraise-b 10
	n2=$(copies way-rl-lowraise-b)
	expect 0 "$n2" lowering_and_raising_grants_nothing
	inside "$anchor" 60000 inside_the_window
	no_turnover
	echo "WAY-RATELIMIT expect suppressed=$((20 - n1 - n2))"
	;;
sysctl-stress)
	# A smoke test: three writers alternate the bursts 3 and 20 as fast as they can while
	# records are made until 10 s after the anchor, inside a window of 15 s that began at the
	# anchor or later (about 8 s of records; kauditd has the rest to copy them, and the check
	# that it has ended inside the window follows); the copies in the window never exceed 20.
	fresh_window 15
	rm -f /tmp/stop
	for w in 1 2 3; do
		( while [ ! -e /tmp/stop ]; do echo 3 > $B; echo 20 > $B; done ) &
	done
	flood way-rl-sysctl-stress "$((anchor + 10000 - $(uptime_ms)))ms"
	touch /tmp/stop
	wait
	n=$(copies way-rl-sysctl-stress)
	if [ "$n" -le $((20 - before)) ]; then ok "never_above_the_larger_burst: $n of $sent copied, at most $((20 - before))"
	else bad "never_above_the_larger_burst: $n of $sent copied, more than $((20 - before))"; fi
	inside "$anchor" 15000 inside_the_window
	no_turnover
	echo "WAY-RATELIMIT expect suppressed=$((sent - n))"
	;;
*)
	bad "case: no known way.ratelimit= case on the command line: $(cat /proc/cmdline)"
	;;
esac
[ "$failed" -eq 0 ] || exit 1
exit 0
