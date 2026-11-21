#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs inside the small guest as root (tools/guest/init), on the dev kernel. One case per boot,
# named on the kernel command line (way.ratelimit=<case>, set by run.sh with the limiter's
# values). The kernel log's rate limiter (printk_ratelimit_state, kernel/printk/printk.c) must
# be governed by its setting from the first record on: a burst given on the command line, or
# written to kernel.printk_ratelimit_burst, counts in the window already running, as if that
# window had opened with it; it never lets more through than the new burst from that moment.
# The records are Linux-audit records of the test's own (guest/auditrec.c), which kauditd copies
# to the kernel log through printk_ratelimit(); a record the limiter suppresses has no copy.
#   boot-allows     the command line raises the limiter to 400 in 60 s: 40 records, 40 copies
#   sysctl-allows   a window opened at the default 10; the sysctl then raises it to 400 in 60 s:
#                   40 records, 40 copies
#   boot-forbids    the command line lowers it to 3 in 60 s: the window that opened during the
#                   boot holds at most 3 copies (or what it had let through before the command
#                   line's values applied, if that was more), whatever the flood
#   sysctl-rewrite  a window opened at 10; the sysctl lowers it to 3 in 60 s and the same value
#                   is written again before each of 40 records: at most 3 copies
# One "WAY-RATELIMIT ok|FAILED <check>" line per check.
set -u
P=/proc/sys/kernel
FLOOD=40
failed=0
ok() { echo "WAY-RATELIMIT ok $*"; }
bad() { echo "WAY-RATELIMIT FAILED $*"; failed=$((failed + 1)); }

case=$(sed -n 's/.*way\.ratelimit=\([a-z-]*\).*/\1/p' /proc/cmdline)
echo "WAY-RATELIMIT case $case: limiter ${P}/printk_ratelimit=$(cat $P/printk_ratelimit) printk_ratelimit_burst=$(cat $P/printk_ratelimit_burst)"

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
# flood <prefix> [<file> <value>]: FLOOD records, then settle.
flood() {
	prefix=$1
	shift
	/way/auditrec "$prefix" "$FLOOD" "$@" > /dev/null 2>/tmp/auditrec.err ||
		{ bad "records_sent: $(cat /tmp/auditrec.err)"; exit 1; }
	settle
}
# first_window: the boot's first audit copy opened the limiter's first window; it must come
# before the command line's values were applied (do_sysctl_args, just before the kernel runs
# init, init/main.c: "Run /init as init process"), and the window must still be running.
# Sets before_values (the copies the window let through before then) and first_ms.
first_window() {
	dmesg > /tmp/log
	at_audit=$(grep -n -m 1 -E '\] audit: type=[0-9]+ ' /tmp/log | cut -d: -f1)
	at_init=$(grep -n -m 1 -F 'Run /init as init process' /tmp/log | cut -d: -f1)
	if [ -z "$at_audit" ] || [ -z "$at_init" ] || [ "$at_audit" -ge "$at_init" ]; then
		bad "first_window_opened_before_the_boot_values: audit copy at line ${at_audit:-none}, init at line ${at_init:-none}"
		exit 1
	fi
	before_values=$(head -n "$at_init" /tmp/log | grep -c -E '\] audit: type=[0-9]+ ')
	first_ms=$(sed -n "${at_audit}p" /tmp/log | awk '{ t = $0; sub(/^\[ */, "", t); sub(/\].*/, "", t); printf "%d", t * 1000 }')
	ok "first_window_opened_before_the_boot_values: first audit copy at ${first_ms} ms, $before_values copies before init"
}
# still_first_window: the whole test ran inside the window the first audit copy opened.
still_first_window() {
	now_ms=$(awk '{ printf "%d", $1 * 1000 }' /proc/uptime)
	if [ "$now_ms" -lt $((first_ms + 59000)) ]; then
		ok "inside_the_first_window: ${now_ms} ms of uptime"
	else
		bad "inside_the_first_window: ${now_ms} ms of uptime, the window opened at ${first_ms} ms"
	fi
}
# values <interval> <burst>: the limiter reads them.
values() {
	if [ "$(cat $P/printk_ratelimit)" = "$1" ] && [ "$(cat $P/printk_ratelimit_burst)" = "$2" ]; then
		ok "limiter_set: interval $1 s, burst $2"
	else
		bad "limiter_set: interval $(cat $P/printk_ratelimit) s, burst $(cat $P/printk_ratelimit_burst), not $1 and $2"
		exit 1
	fi
}
# opener: one record that the window running now (or a new one, at the default) lets through.
opener() {
	/way/auditrec way-rl-open 1 > /dev/null 2>/tmp/auditrec.err ||
		{ bad "opener_sent: $(cat /tmp/auditrec.err)"; exit 1; }
	settle
	[ "$(copies way-rl-open)" = 1 ] || { bad "opener_copied: $(copies way-rl-open) copies"; exit 1; }
	ok "window_open: the opener's record is copied at burst $(cat $P/printk_ratelimit_burst)"
}

case "$case" in
boot-allows)
	values 60 400
	first_window
	flood way-rl-boot-allows
	n=$(copies way-rl-boot-allows)
	[ "$n" = "$FLOOD" ] && ok "all_copied: $n of $FLOOD" ||
		bad "all_copied: $n of $FLOOD records copied under a burst of 400 (the first window kept the default burst)"
	still_first_window
	;;
sysctl-allows)
	opener
	echo 60 > $P/printk_ratelimit
	echo 400 > $P/printk_ratelimit_burst
	values 60 400
	flood way-rl-sysctl-allows
	n=$(copies way-rl-sysctl-allows)
	[ "$n" = "$FLOOD" ] && ok "all_copied: $n of $FLOOD" ||
		bad "all_copied: $n of $FLOOD records copied after the burst was raised to 400 (the window kept the burst it opened with)"
	;;
boot-forbids)
	values 60 3
	first_window
	flood way-rl-boot-forbids
	n=$(copies way-rl-boot-forbids)
	total=$(audits)
	bound=3
	[ "$before_values" -le 3 ] || bound=$before_values
	[ "$n" -lt "$FLOOD" ] && ok "flood_suppressed: $n of $FLOOD copied" ||
		bad "flood_suppressed: $n of $FLOOD copied under a burst of 3"
	[ "$total" -le "$bound" ] && ok "window_holds_the_burst: $total audit copies in the first window, at most $bound" ||
		bad "window_holds_the_burst: $total audit copies in the first window under a burst of 3 (at most $bound; the window kept the default burst)"
	still_first_window
	;;
sysctl-rewrite)
	opener
	echo 60 > $P/printk_ratelimit
	echo 3 > $P/printk_ratelimit_burst
	values 60 3
	flood way-rl-sysctl-rewrite $P/printk_ratelimit_burst 3
	n=$(copies way-rl-sysctl-rewrite)
	[ "$n" -le 3 ] && ok "rewrite_grants_nothing: $n of $FLOOD copied, the burst 3 written before each" ||
		bad "rewrite_grants_nothing: $n of $FLOOD copied under a burst of 3 written before each (more than the burst)"
	;;
*)
	bad "case: no known way.ratelimit= case on the command line: $(cat /proc/cmdline)"
	;;
esac
[ "$failed" -eq 0 ] || exit 1
exit 0
