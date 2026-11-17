#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Keep a real TPM-quoted collector moving with an anchor in flight at the cap.
set -eu
fail() { echo "WAY-RT3-FAILED live lag cap: $*"; exit 1; }
finish() {
	rc=$?
	trap - EXIT
	[ -z "${collector_pid:-}" ] || kill -CONT "$collector_pid" 2>/dev/null || :
	systemctl stop way-auditlog >/dev/null 2>&1 || :
	journalctl -b -u way-auditlog --no-pager > "$WAY_RESULTS/collector.log"
	[ -z "${tpm_pid:-}" ] || kill "$tpm_pid" 2>/dev/null || :
	exit "$rc"
}
trap finish EXIT
mkdir -p /usr/lib/way-auditlog /var/lib/way-auditquote/tpm
cp /way/payload/bin/* /usr/lib/way-auditlog/
chmod 755 /usr/lib/way-auditlog/*
systemd-sysusers /way/payload/systemd/way-auditlog.sysusers
cp /way/payload/systemd/way-auditlog.service /run/systemd/system/
/way/payload/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/payload/swtpm/lib \
	/way/payload/swtpm/swtpm chardev --vtpm-proxy --tpm2 \
	--tpmstate dir=/var/lib/way-auditquote/tpm --seccomp action=none \
	> "$WAY_RESULTS/swtpm.log" 2>&1 &
tpm_pid=$!
n=0
while [ ! -c /dev/tpmrm0 ]; do
	n=$((n+1)); [ "$n" -lt 100 ] || fail 'TPM startup'
	sleep .1
done
chgrp way-auditlog /dev/tpmrm0
chmod 660 /dev/tpmrm0
systemctl daemon-reload
systemctl start way-auditlog
log=/var/lib/way-auditlog/audit.wal
verify=/usr/lib/way-auditlog/way-auditlog
probe=/usr/lib/way-auditlog/probe
"$probe" emit baseline
sleep 3
"$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/baseline.log" \
	|| fail 'baseline real quote'
collector_pid=$(systemctl show way-auditlog -p MainPID --value)
[ "$collector_pid" -gt 1 ] || fail 'collector pid'
kill -STOP "$collector_pid"
"$probe" many 3000 0 > "$WAY_RESULTS/producer.log" || fail 'initial backlog'
"$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/lagged.log" 2>&1 &
verify_pid=$!
start=$(date +%s)
last_growth=$start
last_size=$(stat -c %s "$log")
batch=43
n=0
while kill -0 "$verify_pid" 2>/dev/null; do
	n=$((n+1)); [ "$n" -lt 400 ] || fail 'verifier exceeded 100 s'
	current=$(date +%s)
	[ "$((current - start))" -le 70 ] || fail 'verifier exceeded 70 s cap'
	# The 20 ms pulse reproduces fourth-leg attempt 3. Do not tune it to make
	# the final anchor land before the cap: that is the behaviour under test.
	kill -CONT "$collector_pid"
	sleep .02
	kill -STOP "$collector_pid"
	size=$(stat -c %s "$log")
	if [ "$size" -gt "$last_size" ]; then last_growth=$current; last_size=$size; fi
	[ "$((current - last_growth))" -lt 4 ] || fail 'collector made no WAL progress'
	kernel_head=$("$probe" status | sed -n 's/.*head=\([0-9]*\).*/\1/p')
	journal_frames=$((size / 512))
	backlog=$((kernel_head - journal_frames))
	# Keep more than one collector pulse queued, within the kernel's audit
	# buffer. The 700-record floor let the verifier catch up; a 3000-record
	# replenishment made the buffer report GAPs. Both fail this fixture.
	if [ "$backlog" -lt 1500 ]; then
		"$probe" many 1000 "$batch" >> "$WAY_RESULTS/producer.log" || fail 'backlog replenishment'
		batch=$((batch + 1000))
	fi
	sleep .2
done
rc=0
wait "$verify_pid" || rc=$?
elapsed=$(($(date +%s) - start))
[ "$elapsed" -ge 58 ] && [ "$elapsed" -le 70 ] || fail "cap was ${elapsed}s"
grep -q 'way-auditlog: INCONCLUSIVE' "$WAY_RESULTS/lagged.log" || fail 'not inconclusive'
grep -q 'inconclusive: collector lag' "$WAY_RESULTS/lagged.log" || fail 'lag reason absent'
grep -q 'live check retrying' "$WAY_RESULTS/lagged.log" || fail 'never retried'
summary=$(grep '^boot=' "$WAY_RESULTS/lagged.log" | tail -1)
printf '%s\n' "$summary" | grep -q 'intact=yes .*gaps=0 dropped=0 unstated=0 breaks=0 anchor_failures=0' || fail 'chain not intact'
printf '%s\n' "$summary" | grep -q 'pcr_mismatch=false boot_pcr_moved=false' || fail 'PCR mismatch'
last=$(grep '^way-auditlog: \(inconclusive: collector lag\|FAILED:\).*pending=' "$WAY_RESULTS/lagged.log" | tail -1)
[ -n "$last" ] || fail 'no final cap sample'
pending=$(printf '%s\n' "$last" | sed -n 's/.*pending=\([0-9]*\).*/\1/p')
anchored=$(printf '%s\n' "$last" | sed -n 's/.*anchored=\([0-9]*\).*/\1/p')
[ -n "$pending" ] && [ -n "$anchored" ] || fail 'cap sample lacks anchor counts'
if [ "$pending" -le "$anchored" ]; then
	echo "WAY-RT3-NOTRUN RT3-4 no in-flight anchor at cap after ${elapsed}s pending=$pending anchored=$anchored exit=$rc"
elif [ "$rc" -eq 3 ]; then
	case $last in
	*'inconclusive: collector lag'*)
		echo "WAY-RT3-HELD RT3-4 clean collector lag with in-flight anchor ended INCONCLUSIVE exit 3 after ${elapsed}s pending=$pending anchored=$anchored" ;;
	*) fail 'exit 3 without collector-lag verdict' ;;
	esac
elif [ "$rc" -eq 1 ]; then
	case $last in
	*'FAILED: required quoted coverage is missing'*)
		echo "WAY-RT3-OPEN RT3-4 clean collector lag with in-flight anchor ended FAILED exit 1 after ${elapsed}s pending=$pending anchored=$anchored" ;;
	*) fail 'exit 1 for another reason' ;;
	esac
else
	fail "verifier exited $rc with an in-flight anchor after ${elapsed}s"
fi
