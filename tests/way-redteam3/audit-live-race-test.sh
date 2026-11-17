#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest-only mutation of a private WAL while a live TPM check is retrying.
set -eu
fail() { echo "WAY-RT3-FAILED live race: $*"; exit 1; }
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
mode=$(cat /way/payload/mode)
case "$mode" in rewrite|truncate) ;; *) fail mode ;; esac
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
"$probe" emit before-race
sleep 3
"$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/baseline.log" \
	|| fail 'baseline real quote'
collector_pid=$(systemctl show way-auditlog -p MainPID --value)
[ "$collector_pid" -gt 1 ] || fail 'collector pid'
kill -STOP "$collector_pid"
"$probe" emit after-pause
"$verify" verify "$log" --live --require-quoted \
	> "$WAY_RESULTS/raced.log" 2>&1 &
verify_pid=$!
n=0
until grep -q 'live check retrying' "$WAY_RESULTS/raced.log"; do
	if ! kill -0 "$verify_pid" 2>/dev/null; then fail 'verifier exited before retry'; fi
	n=$((n+1)); [ "$n" -lt 100 ] || fail 'verifier did not retry'
	sleep .05
done
if [ "$mode" = rewrite ]; then
	python3 - "$log" <<'PY'
import sys
with open(sys.argv[1], 'r+b') as stream:
    stream.seek(100)
    value = stream.read(1)
    stream.seek(100)
    stream.write(bytes([value[0] ^ 1]))
PY
else
	bytes=$(stat -c %s "$log")
	[ "$bytes" -ge 1024 ] || fail 'journal too short to cut'
	truncate -s "$((bytes - 512))" "$log"
fi
rc=0
wait "$verify_pid" || rc=$?
[ "$rc" -eq 1 ] || fail "raced verifier exited $rc"
if [ "$mode" = rewrite ]; then
	grep -Eq 'journal changed during live verification|hash|digest' "$WAY_RESULTS/raced.log" \
		|| fail 'rewrite refusal lacks evidence'
else
	grep -q 'journal shortened during live verification' "$WAY_RESULTS/raced.log" \
		|| fail 'truncation refusal lacks evidence'
fi
echo "WAY-RT3-HELD live $mode during retry refused with exit 1"
