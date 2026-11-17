#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs as root only inside the signed QEMU initramfs.
set -eu
cd /way
if grep -q 'way.release-permissive=' /proc/cmdline; then
    exec sh ./permissive-test.sh
fi
. ./measured.sh
# A failure prints what the verifier and the collector said: /tmp is gone afterwards.
fail() { echo "WAY-RELEASE FAILED $*"; way_show_logs /tmp/verify.log /tmp/collector.log; exit 1; }
[ -d /sys/firmware/efi ] || fail 'UEFI missing'
mkdir -p /sys/firmware/efi/efivars
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
state=$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | awk 'NF == 5 {print $5}')
[ "$state" = 1 ] || fail 'Secure Boot disabled'
n=0
while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'TPM startup'; sleep .1; done
# A boot the firmware did not measure is refused here, in a line of its own, before its
# registers are offered for enrolment.
way_boot_measured release-quote || fail 'this boot was not measured by the firmware; nothing was enrolled'
./tpm-fault dump-boot-pcr > /tmp/boot-pcrs
printf 'WAY-RELEASE-PCRS '
od -An -tx1 -v /tmp/boot-pcrs | tr -d ' \n'
printf '\nWAY-RELEASE-EVENTLOG-BEGIN\n'
base64 /sys/kernel/security/tpm0/binary_bios_measurements
printf 'WAY-RELEASE-EVENTLOG-END\n'
# The host independently replays the event log and signs off the enrolment.
read -r pin || fail 'host enrolment input'
printf '%s' "$pin" | grep -Eq '^[0-9a-f]{64}$' || fail 'invalid host enrolment'
printf 'WAYBOOT01\n%s\n' "$pin" > /tmp/boot.enrolment
mkdir -m 700 /tmp/release
mkdir -p /way/payload
ln -s ../test.sh /way/payload/test.sh
./way-auditlog link /tmp/release/audit.wal || fail 'link'
./way-auditlog collect /tmp/release/audit.wal > /tmp/collector.log 2>&1 &
collector=$!
./probe emit release-boot
# A quote can take several seconds beside other guests: poll for it, up to 60 s.
n=0
while [ "$n" -lt 600 ]; do
    if ./way-auditlog verify /tmp/release/audit.wal --live \
        --boot-enrolment /tmp/boot.enrolment --require-enrolled > /tmp/verify.log 2>&1 &&
        grep -q 'anchored=quoted' /tmp/verify.log; then
        break
    fi
    kill -0 "$collector" || fail 'collector stopped early'
    n=$((n + 1))
    sleep .1
done
[ "$n" -lt 600 ] || { cat /tmp/verify.log; fail 'collector did not quote the boot'; }
kill -TERM "$collector"
wait "$collector" || fail 'collector shutdown'
./way-auditlog verify /tmp/release/audit.wal --live \
    --boot-enrolment /tmp/boot.enrolment --require-enrolled > /tmp/verify.log || {
        cat /tmp/verify.log; fail 'strict release enrolment';
    }
grep -q 'anchored=quoted' /tmp/verify.log || fail 'clean boot not quoted'
echo 'WAY-RELEASE PASS clean boot enrolled-quoted'
