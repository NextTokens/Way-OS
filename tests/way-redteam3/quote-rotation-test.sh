#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only inside the project's private TPM instance guest.
set -eu
fail() { echo "WAY-RT3-FAILED quote rotation: $*"; exit 1; }
finish() {
	rc=$?
	trap - EXIT
	systemctl stop way-auditlog >/dev/null 2>&1 || :
	journalctl -b -u way-auditlog --no-pager > "$WAY_RESULTS/collector.log"
	cp /var/lib/way-auditlog/audit.wal "$WAY_RESULTS/audit.wal" 2>/dev/null || :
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
fault=/usr/lib/way-auditlog/tpm-fault
verify=/usr/lib/way-auditlog/way-auditlog
log=/var/lib/way-auditlog/audit.wal
if [ -f /var/lib/way-auditquote/rotation-first ]; then
	"$fault" change-eps || fail 'ChangeEPS'
fi
systemctl daemon-reload
systemctl start way-auditlog
/usr/lib/way-auditlog/probe emit rotation
sleep 3
systemctl stop way-auditlog
rc=0
"$verify" verify "$log" --live > "$WAY_RESULTS/live.log" || rc=$?
if [ -f /var/lib/way-auditquote/rotation-first ]; then
	[ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || fail "live verification result $rc"
else
	[ "$rc" -eq 0 ] || fail "first live verification result $rc"
fi
grep -q 'anchored=quoted' "$WAY_RESULTS/live.log" || fail 'no real quote'
pin=$(sed -n 's/.*ak_sha256=\([0-9a-f]*\).*/\1/p' "$WAY_RESULTS/live.log" | tail -1)
[ "${#pin}" -eq 64 ] || fail 'missing key digest'
if [ ! -f /var/lib/way-auditquote/rotation-first ]; then
	printf '%s\n' "$pin" > /var/lib/way-auditquote/rotation-first
	"$fault" shutdown || fail 'first TPM shutdown'
	echo 'WAY-RT3-HELD first real TPM quote pinned'
	exit 0
fi
first=$(cat /var/lib/way-auditquote/rotation-first)
[ "$first" != "$pin" ] || fail 'ChangeEPS did not rotate the key'
rc=0
"$verify" verify "$log" --ak-sha256 "$first" --require-quoted \
	> "$WAY_RESULTS/first-only.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "first pin alone result $rc"
grep -q 'anchored=recorded-unquoted' "$WAY_RESULTS/first-only.log" || fail 'missing live key not weak'
rc=0
"$verify" verify "$log" --ak-sha256 "$pin" --require-quoted \
	> "$WAY_RESULTS/second-only.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "second pin alone result $rc"
grep -q 'anchored=recorded-unquoted' "$WAY_RESULTS/second-only.log" || fail 'missing first key not weak'
rc=0
"$verify" verify "$log" --ak-sha256 0000000000000000000000000000000000000000000000000000000000000000 --require-quoted \
	> "$WAY_RESULTS/unpinned.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "untrusted key result $rc"
"$verify" verify "$log" --ak-sha256 "$first" --ak-sha256 "$pin" --require-quoted \
	> "$WAY_RESULTS/both.log" || fail 'both real keys not accepted'
[ "$(grep -c 'anchored=quoted' "$WAY_RESULTS/both.log")" -eq 2 ] || fail 'both boots not quoted'
echo 'WAY-RT3-HELD two real TPM quotes require both independent pins'
