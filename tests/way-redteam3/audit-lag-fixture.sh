# SPDX-License-Identifier: GPL-3.0-or-later
# The fixture of the two live audit-lag tests (audit-lag-cap-test.sh, audit-lag-pending-test.sh),
# sourced by them in the guest. It runs `way-auditlog verify --live --require-quoted` until the
# verifier's own 60 s cap (LIVE_MAX, services/auditlog/verify.rs) and holds the state under test
# for the whole wait: a running collector (its process alive, its lock held) that keeps moving
# but is behind the kernel head at EVERY sample the verifier takes, whatever the collector's
# speed on a given run.
#
# Why the earlier fixture did not hold: it resumed the collector for 30 ms in each round and
# fed records so as to keep a backlog of 1500. One pulse of a fast collector drains everything
# the ring holds (drain() reads until the head): the run of the integration of wave 13 drained
# 960 to 2112 records per pulse and reached the head in 32 of 35 pulses, so the verifier, which
# samples about every 0.5 s while the collector runs, met a caught-up journal at its cap and
# answered VERIFIED, rightly. No backlog the 4096-record ring can hold outlasts a fast enough
# pulse, so a margin of records alone cannot make the state hold.
#
# How it holds now, by construction, not by rates:
#   1. The verifier and the collector never run at the same time: the verifier is stopped
#      (SIGSTOP, waited for until the kernel shows it stopped) before each collector pulse and
#      resumed only after the collector is stopped again.
#   2. Before the verifier is resumed the fixture reads the journal's last record exactly (its
#      sequence number and kind from the WAL's last RECORD frame) and the kernel's head; if the
#      pulse caught up, it adds one record first. So at every resume the head is strictly ahead
#      of the journal, and nothing makes the journal move while the verifier runs.
#   3. The journal advances in every round (rounds of at most about 2 s, below the verifier's
#      5 s idle limit LIVE_IDLE), so the verifier sees a collector that moves, and waits to its
#      cap rather than giving up as idle.
#   4. At 56 s the tail the test asks for is arranged with the verifier stopped (see
#      fixture_final), and from then on nothing changes: the collector stays stopped, nothing
#      writes records. The verifier's cap sample (at 60 s or later on its own clock, which
#      starts after this fixture's) then meets the same frozen state as the samples before it.
# Margins, from the rates measured on this machine (the integration's runs of 2026-11-19, the
# saved results/lagged.log of both tests; the probe's own pacing in tests/way-auditlog/probe.c):
#   - producer: 70 records a burst, 100 ms apart; a top-up of 1000 is about 1035 records (the
#     mints and the kernel's anchors) in about 1.5 s; the head grew by at most 364 between two
#     samples. A top-up starts only when its measured duration times 1.5 ends before 54.5 s, so
#     no record is written in the last 1.5 s before the final arrangement or after it.
#   - ring: 4096 records (security/way/audit.h). The fixture tops up by 1000 only when the
#     backlog is below 1500, so the backlog never exceeds about 2600 records (2500 plus the top-
#     up's own extras plus reserves): a margin of about 1500 records, two seconds of the
#     producer's rate with no drain at all. The first backlog, 3000 records with the collector
#     stopped, reached head 3099 (margin 997). A gap the ring reports fails the fixture.
#   - idle: a round is the pulse, the reads (about 0.1 s) and at most one top-up (1.5 s);
#     measured rounds took 1.7 s. A journal that does not advance for 3 s fails the fixture
#     (the verifier's limit is 5 s). The final arrangement starts at 56 s and must end by 58 s:
#     the verifier then sees progress again at its next sample (at most 0.5 s later), so its
#     idle limit cannot fall before 61 s, after its cap; and at least 2 s of frozen state, four
#     of its 0.5 s samples, come before the cap.
#   - the TPM (the in-flight tail only): swtpm is stopped for at most 0.4 s, against the 750 ms
#     the kernel waits for a PCR_Extend (drivers/char/tpm/tpm2-cmd.c).
# When any of this did not hold, the test prints WAY-RT3-NOTHELD and exits 4: not a pass, not a
# verdict on the product (the runner fails the step; run-audit-lag-*.sh names it). A verifier
# that has not ended by 72 s is killed and the test fails, exit 1, naming a product failure.
#
# Uses: $log $verify $probe $collector_pid $tpm_pid $WAY_RESULTS. Sets verify_pid, rc, elapsed.

notheld() {
	echo "WAY-RT3-NOTHELD $fixture_name: $*"
	exit 4
}
now_cs() { # centiseconds since boot
	read -r up _ < /proc/uptime
	echo "${up%.*}${up#*.}"
}
halt() { # <pid>: stop it and wait until the kernel shows it stopped
	kill -STOP "$1"
	waits=0
	until [ "$(sed 's/^.*) \(.\).*/\1/' "/proc/$1/stat" 2>/dev/null)" = T ]; do
		waits=$((waits + 1)); [ "$waits" -lt 200 ] || notheld "process $1 did not stop within 2 s"
		sleep .01
	done
}
u32() { od -An -tu4 -j "$1" -N4 "$log" | tr -d ' '; }
u64() { od -An -tu8 -j "$1" -N8 "$log" | tr -d ' '; }
journal_tail() { # sets j_seq, j_kind: the journal's last record, from its last RECORD frame
	frames=$(($(stat -c %s "$log") / 512))
	i=$((frames - 1)); j_seq=; j_kind=
	while [ "$i" -ge 0 ] && [ "$i" -ge $((frames - 32)) ]; do
		[ "$(od -An -c -j $((i * 512)) -N8 "$log" | tr -d ' ')" = WAYLOG01 ] ||
			notheld "journal frame $i has no frame magic"
		case $(u32 $((i * 512 + 8))) in
		1) j_kind=$(u32 $((i * 512 + 60))); j_seq=$(u64 $((i * 512 + 64))); return ;;
		2) notheld "the journal holds a GAP: the ring was overrun" ;;
		esac
		i=$((i - 1))
	done
	notheld "no RECORD frame in the journal's last 32 frames"
}
kernel_state() { # sets k_head, k_anchored
	status=$("$probe" status) || notheld 'probe status'
	k_head=$(printf '%s\n' "$status" | sed -n 's/^head=\([0-9]*\) .*/\1/p')
	k_anchored=$(printf '%s\n' "$status" | sed -n 's/.* anchored=\([0-9]*\) .*/\1/p')
	[ -n "$k_head" ] && [ -n "$k_anchored" ] || notheld "probe status unreadable: $status"
}
kernel_settled() { # wait until the kernel has anchored its head and nothing moves for 50 ms
	waits=0
	while :; do
		kernel_state; first=$k_head
		sleep .05
		kernel_state
		[ "$k_head" != "$first" ] || [ "$k_anchored" -lt $((k_head - 1)) ] || return 0
		waits=$((waits + 1)); [ "$waits" -lt 20 ] || notheld "the kernel head did not settle in 1 s"
	done
}
note() { echo "$*" >> "$WAY_RESULTS/fixture.log"; }
reserve=0
ahead() { # the journal must be behind the head before the verifier may run again
	journal_tail; kernel_state
	if [ "$j_seq" -ge "$k_head" ]; then
		reserve=$((reserve + 1))
		"$probe" emit "reserve-$reserve" || notheld 'reserve record'
		kernel_state
	fi
	[ "$k_head" -gt "$j_seq" ] || notheld "journal at $j_seq, kernel head $k_head after a reserve record"
}

# fixture_run <pulse> <anchored|in-flight>
fixture_run() {
	pulse=$1 tail=$2
	t0=$(now_cs)
	"$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/lagged.log" 2>&1 &
	verify_pid=$!
	[ "$(cat "/proc/$verify_pid/comm" 2>/dev/null)" = way-auditlog ] ||
		notheld "process $verify_pid is not the verifier"
	final_at=$((t0 + 5600)) topup_by=$((t0 + 5450)) topup_cs=250
	journal_tail; last_seq=$j_seq last_advance=$t0 batch=43 round=0
	note "start t0=$t0 journal=$j_seq pulse=$pulse tail=$tail"
	while kill -0 "$verify_pid" 2>/dev/null && [ "$(now_cs)" -lt "$final_at" ]; do
		round=$((round + 1))
		halt "$verify_pid"
		kill -CONT "$collector_pid"
		sleep "$pulse"
		halt "$collector_pid"
		before=$last_seq
		ahead
		now=$(now_cs)
		if [ "$j_seq" -gt "$last_seq" ]; then last_seq=$j_seq last_advance=$now; fi
		[ $((now - last_advance)) -lt 300 ] ||
			notheld "the journal did not advance for $(((now - last_advance) / 100)) s (the verifier's idle limit is 5 s)"
		note "round=$round t=$((now - t0)) drained=$((j_seq - before)) journal=$j_seq head=$k_head backlog=$((k_head - j_seq)) reserve=$reserve"
		kill -CONT "$verify_pid"
		if [ $((k_head - j_seq)) -lt 1500 ] && [ $((now + topup_cs)) -lt "$topup_by" ]; then
			started=$(now_cs)
			"$probe" many 1000 "$batch" >> "$WAY_RESULTS/producer.log" || notheld 'backlog top-up'
			batch=$((batch + 1000))
			topup_cs=$((($(now_cs) - started) * 3 / 2))
		fi
		sleep .2
	done
	if kill -0 "$verify_pid" 2>/dev/null; then fixture_final; fi
	fixture_wait
	fixture_check
}

# The verifier's cap falls 60 s after its own start (LIVE_MAX), which is after t0; its last
# sample may add up to ten 100 ms PCR re-samples (LIVE_MISMATCH_SAMPLES), and the tests accept
# a cap up to 70 s. A verifier still running at 72 s did not stop at its cap: that is the
# product's failure, said as such, not a runner timeout and not a fixture that did not hold.
fixture_wait_limit=7200
fixture_wait() {
	while kill -0 "$verify_pid" 2>/dev/null; do
		if [ $(($(now_cs) - t0)) -ge "$fixture_wait_limit" ]; then
			kill -CONT "$verify_pid" 2>/dev/null || :
			kill -KILL "$verify_pid" 2>/dev/null || :
			echo "WAY-RT3-FAILED $fixture_name: product failure: the verifier did not stop by $((fixture_wait_limit / 100)) s (its cap is 60 s)"
			exit 1
		fi
		sleep .1
	done
	rc=0
	wait "$verify_pid" || rc=$?
	verify_pid=
	elapsed=$((($(now_cs) - t0) / 100))
}

# The tail at the cap, arranged with the verifier stopped: the collector catches up whole (the
# journal then ends with the kernel's anchor of its last record) and is stopped; then
#   anchored:  one more record is written and anchored by the kernel; the journal's tail stays
#              the anchor: pending <= anchored at the cap, the anchored-tail control;
#   in-flight: swtpm is stopped, so the kernel cannot extend and no anchor record can follow;
#              three records are written and the collector drains them; then swtpm resumes and
#              the kernel's anchor lands in the ring only: the journal ends with records past
#              its last anchor, pending > anchored at the cap.
fixture_final() {
	halt "$verify_pid"
	kill -CONT "$collector_pid"
	# Caught up, and the journal unchanged for 0.2 s: a checkpoint the catching up started (its
	# quote takes the TPM some tens of ms) has been written whole.
	stable_since= size=
	while :; do
		sleep .02
		journal_tail; kernel_state
		now=$(now_cs) now_size=$(stat -c %s "$log")
		if [ "$j_seq" -eq "$k_head" ] && [ "$now_size" = "$size" ]; then
			stable_since=${stable_since:-$now}
			[ $((now - stable_since)) -lt 20 ] || break
		else
			stable_since=
		fi
		size=$now_size
		[ "$now" -lt $((t0 + 5750)) ] || notheld 'the collector did not catch up and settle by 57.5 s'
	done
	halt "$collector_pid"
	journal_tail
	[ "$j_kind" = 2 ] || notheld "the caught-up journal ends with a record of kind $j_kind, not the kernel's anchor"
	case $tail in
	anchored)
		"$probe" emit final-anchored || notheld 'final record'
		kernel_settled
		journal_tail
		[ "$j_kind" = 2 ] || notheld "the anchored tail is a record of kind $j_kind" ;;
	in-flight)
		kill -STOP "$tpm_pid"
		stopped=$(now_cs)
		for n in 1 2 3; do "$probe" emit "final-in-flight-$n" || notheld 'final records'; done
		kernel_state; target=$k_head
		kill -CONT "$collector_pid"
		waits=0
		while journal_tail; [ "$j_seq" -lt "$target" ]; do
			waits=$((waits + 1)); [ "$waits" -lt 20 ] || { kill -CONT "$tpm_pid"; notheld 'the collector did not take the final records'; }
			sleep .01
		done
		# The collector may wait for the TPM now: stop it first, resume the TPM, then wait.
		kill -STOP "$collector_pid"
		kill -CONT "$tpm_pid"
		held=$(($(now_cs) - stopped))
		halt "$collector_pid"
		[ "$held" -le 40 ] || notheld "swtpm was stopped for ${held}0 ms (the kernel waits 750 ms for an extension)"
		kernel_settled
		journal_tail
		case $j_kind in 2|3) notheld "the in-flight tail ends with an anchor record (kind $j_kind)" ;; esac ;;
	esac
	kernel_state
	[ "$k_head" -gt "$j_seq" ] || notheld "final journal $j_seq is not behind head $k_head"
	now=$(now_cs)
	note "final t=$((now - t0)) journal=$j_seq kind=$j_kind head=$k_head anchored=$k_anchored tail=$tail"
	[ "$now" -le $((t0 + 5800)) ] || notheld "the final arrangement ended at $(((now - t0) / 100)) s, after 58 s"
	kill -CONT "$verify_pid"
}

# What the verifier saw must agree with what the fixture held: every sample behind the head,
# the cap sample too, and the tail the test asked for. Run after the verifier has ended.
fixture_check() {
	grep -q '^final ' "$WAY_RESULTS/fixture.log" ||
		[ "$rc" -ne 3 ] || notheld 'the verifier ended before the final arrangement'
	samples=$(sed -n 's/.*journal_seq=\([0-9]*\) kernel_head=\([0-9]*\) pending=\([0-9]*\) anchored=\([0-9]*\).*/\1 \2 \3 \4/p' \
		"$WAY_RESULTS/lagged.log")
	[ -n "$samples" ] || notheld 'the verifier printed no sample'
	printf '%s\n' "$samples" | awk '$1 >= $2 { bad++ } END { exit bad > 0 }' ||
		notheld 'a verifier sample saw the journal at the kernel head'
	gaps=$(sed -n 's/^boot=.* gaps=\([0-9]*\) .*/\1/p' "$WAY_RESULTS/lagged.log" | tail -n 1)
	[ "${gaps:-0}" -eq 0 ] || notheld "the journal states $gaps gaps: the ring was overrun"
	grep -q '^final ' "$WAY_RESULTS/fixture.log" || return 0
	# The last sample is the cap's when the verifier ended on lag; its journal is the final one.
	set -- $(printf '%s\n' "$samples" | tail -n 1)
	final=$(sed -n 's/^final .* journal=\([0-9]*\) .*/\1/p' "$WAY_RESULTS/fixture.log")
	[ "$1" -eq "$final" ] || notheld "the last sample saw journal $1, not the final $final"
	case $tail in
	anchored) [ "$3" -le "$4" ] || notheld "the cap sample has an anchor in flight (pending=$3 anchored=$4)" ;;
	in-flight) [ "$3" -gt "$4" ] || notheld "the cap sample has no anchor in flight (pending=$3 anchored=$4)" ;;
	esac
}
