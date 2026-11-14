#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only in the signed test initramfs in a Secure Boot QEMU guest.
set -eu
cd /way
fail() { echo "WAY-AUDITQUOTE FAILED $*"; exit 1; }
[ -d /sys/firmware/efi ] || fail 'UEFI missing'
mkdir -p /sys/firmware/efi/efivars
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
state=$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | awk 'NF == 5 {print $5}')
[ "$state" = 1 ] || fail 'Secure Boot off'
n=0
while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'TPM startup'; sleep .1; done
for mode in source middle return; do
    if grep -q "way.audit-replay=$mode" /proc/cmdline; then
        exec sh ./secureboot-replay-test.sh "$mode"
    fi
done
mkdir -m 700 /tmp/auditquote
log=/tmp/auditquote/audit.wal
./way-auditlog link "$log" || fail 'journal link'
./way-auditlog collect "$log" > /tmp/auditquote/collector-first.log 2>&1 &
collector=$!
./probe emit secureboot-first
sleep 3
kill -0 "$collector" || fail 'first collector stopped'
kill -TERM "$collector"
wait "$collector" || fail 'first collector shutdown'
./tpm-fault dump-boot-pcr > /tmp/auditquote/boot-pcrs
pin=$(sha256sum /tmp/auditquote/boot-pcrs | cut -d' ' -f1)
printf 'WAYBOOT01\n%s\n' "$pin" > /tmp/auditquote/boot-enrolment
printf 'WAYBOOT01\n%s\n' '0000000000000000000000000000000000000000000000000000000000000000' > /tmp/auditquote/wrong-enrolment
./way-auditlog verify "$log" --live --boot-enrolment /tmp/auditquote/boot-enrolment --require-enrolled > /tmp/auditquote/pinned.log || fail 'correct boot enrolment'
grep -q 'anchored=quoted' /tmp/auditquote/pinned.log || fail 'correct pin lacked quoted verdict'
grep -q "boot_pcr_sha256=$pin" /tmp/auditquote/pinned.log || fail 'pin disagrees with independent TPM read'
rc=0
./way-auditlog verify "$log" --live > /tmp/auditquote/unpinned.log || rc=$?
[ "$rc" -eq 0 ] || fail 'live-consistent Secure Boot boot failed without enrolment'
grep -q 'anchored=live' /tmp/auditquote/unpinned.log || fail 'unpinned Secure Boot promoted to quoted'
rc=0
./way-auditlog verify "$log" --live --require-quoted > /tmp/auditquote/unpinned-strict.log 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail 'unpinned Secure Boot passed strict policy'
rc=0
./way-auditlog verify "$log" --live --boot-enrolment /tmp/auditquote/wrong-enrolment > /tmp/auditquote/wrong-pin.log 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail 'wrong Secure Boot pin did not weaken verdict'
grep -q 'anchored=live' /tmp/auditquote/wrong-pin.log || fail 'wrong pin had quoted verdict'
rc=0
./way-auditlog verify "$log" --live --require-enrolled --boot-enrolment /tmp/auditquote/wrong-enrolment > /tmp/auditquote/wrong-pin-strict.log 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail 'wrong Secure Boot pin passed strict policy'
ak=$(sed -n 's/.*ak_sha256=\([0-9a-f]*\).*/\1/p' /tmp/auditquote/pinned.log)
./tpm-fault extend11 || fail 'PCR11 extend'
./way-auditlog collect "$log" > /tmp/auditquote/collector-moved.log 2>&1 &
collector=$!
./probe emit secureboot-moved
sleep 3
kill -0 "$collector" || fail 'collector stopped after PCR11 movement'
kill -TERM "$collector"
wait "$collector" || fail 'collector shutdown after PCR11 movement'
grep -q 'boot-chain PCRs moved within boot' /tmp/auditquote/collector-moved.log || fail 'PCR11 movement was not detected'
rc=0
./way-auditlog verify "$log" --ak-sha256 "$ak" --boot-enrolment /tmp/auditquote/boot-enrolment > /tmp/auditquote/moved.log || rc=$?
[ "$rc" -eq 2 ] || fail 'PCR11 movement did not give a weak verdict'
grep -q 'anchored=recorded-unquoted' /tmp/auditquote/moved.log || fail 'PCR11 movement remained quoted'
grep -q 'shutdown=true' /tmp/auditquote/moved.log || fail 'PCR11 movement lost shutdown'
./way-auditlog collect "$log" > /tmp/auditquote/collector-resumed.log 2>&1 &
collector=$!
sleep 2
kill -0 "$collector" || fail 'collector could not reload PCR11 journal'
kill -TERM "$collector"
wait "$collector" || fail 'collector could not stop after reload'
echo 'WAY-AUDITQUOTE PASS Secure Boot pin, PCR11 movement, journal reload and shutdown'
