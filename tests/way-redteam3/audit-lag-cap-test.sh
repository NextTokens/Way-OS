#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Keep a real TPM-quoted collector moving but behind the kernel for one minute, its journal
# ending with the kernel's anchor at the cap (the anchored-tail control): the verifier must
# end at its 60 s cap, INCONCLUSIVE for collector lag, exit 3. The state is held by
# audit-lag-fixture.sh; when it did not hold the test says WAY-RT3-NOTHELD and exits 4.
set -eu
fail() { echo "WAY-RT3-FAILED live lag cap: $*"; exit 1; }
finish() {
	rc=$?
	trap - EXIT
	# The fixture may have left the verifier, the collector or swtpm stopped.
	[ -z "${verify_pid:-}" ] || { kill -CONT "$verify_pid"; kill "$verify_pid"; } 2>/dev/null || :
	[ -z "${tpm_pid:-}" ] || kill -CONT "$tpm_pid" 2>/dev/null || :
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
fixture_name='live lag cap'
. /way/payload/audit-lag-fixture.sh
fixture_run .03 anchored
[ "$rc" -eq 3 ] || fail "verifier exited $rc after ${elapsed}s"
[ "$elapsed" -ge 58 ] && [ "$elapsed" -le 70 ] || fail "cap was ${elapsed}s"
grep -q 'way-auditlog: INCONCLUSIVE' "$WAY_RESULTS/lagged.log" || fail 'not inconclusive'
grep -q 'inconclusive: collector lag' "$WAY_RESULTS/lagged.log" || fail 'lag reason absent'
grep -q 'live check retrying' "$WAY_RESULTS/lagged.log" || fail 'never retried'
echo "WAY-RT3-HELD live quoted lag capped at ${elapsed}s with exit 3"
