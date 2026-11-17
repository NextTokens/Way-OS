#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest-only release enrolment replay test, on a private QEMU TPM and disk.
set -eu
cd /way
mkdir -p /way/payload
ln -s ../test.sh /way/payload/test.sh
. ./measured.sh
# A failure prints what the verifier and the collector said: /tmp is gone afterwards.
fail() {
    echo "WAY-RELEASE FAILED permissive: $*"
    way_show_logs /tmp/source-verify.log /tmp/source-collector.log /tmp/middle-*.log
    exit 1
}
[ -d /sys/firmware/efi ] || fail 'UEFI missing'
mkdir -p /sys/firmware/efi/efivars
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
secure=$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | awk 'NF == 5 {print $5}')
[ "$secure" = 1 ] || fail 'Secure Boot disabled'
mode=$(sed -n 's/.*way.release-permissive=\([^ ]*\).*/\1/p' /proc/cmdline)
[ "$mode" = source ] || [ "$mode" = middle ] || fail 'mode'
n=0
while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'TPM startup'; sleep .1; done
# Both boots print their registers; one the firmware did not measure is refused here, in a
# line of its own, before it is enrolled or compared with an enrolment.
way_boot_measured "release-$mode" || fail 'this boot was not measured by the firmware; nothing was enrolled'
[ -b /dev/vdb ] || fail 'state disk'
mkdir -p /tmp/release-state
mount -t ext4 /dev/vdb /tmp/release-state || fail 'state mount'
mkdir -p /tmp/release-state/journal
chmod 700 /tmp/release-state/journal
log=/tmp/release-state/journal/audit.wal
enrol=/tmp/release-state/boot.enrolment
pinfile=/tmp/release-state/ak-pin
if [ "$mode" = middle ]; then
    [ ! -c /dev/way ] || fail 'permissive boot has Way device'
    [ -f "$enrol" ] || fail 'release enrolment absent'
    ./secureboot-replay "$log" || fail 'fresh quote replay'
    grep -a -q 'secure-forged' "$log" || fail 'forged event absent'
    pin=$(cat "$pinfile")
    ./tpm-fault dump-boot-pcr > /tmp/middle-pcrs || fail 'middle boot PCRs'
    middlepin=$(sha256sum /tmp/middle-pcrs | cut -d' ' -f1)
    printf 'WAYBOOT01\n%s\n' "$middlepin" > /tmp/middle-own.enrolment
    ./way-auditlog verify "$log" --ak-sha256 "$pin" \
        --boot-enrolment /tmp/middle-own.enrolment --require-enrolled > /tmp/middle-own.log ||
        fail 'fresh quote invalid under own measurements'
    grep -q 'anchored=quoted' /tmp/middle-own.log || fail 'fresh quote lacks anchored verdict'
    rc=0
    ./way-auditlog verify "$log" --ak-sha256 "$pin" --boot-enrolment "$enrol" \
        > /tmp/middle-release.log || rc=$?
    [ "$rc" -eq 2 ] || fail 'release enrolment promoted permissive boot'
    grep -q 'anchored=recorded-unquoted' /tmp/middle-release.log || fail 'weak verdict absent'
    rc=0
    ./way-auditlog verify "$log" --ak-sha256 "$pin" --boot-enrolment "$enrol" \
        --require-enrolled > /tmp/middle-strict.log 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || fail 'strict release enrolment accepted replay'
    ./tpm-fault shutdown || fail 'TPM shutdown'
    echo 'WAY-RELEASE PASS release enrolment keeps permissive replay weak'
    exit 0
fi
[ -c /dev/way ] || fail 'source Way device'
./tpm-fault dump-boot-pcr > /tmp/source-pcrs || fail 'source boot PCRs'
printf 'WAY-RELEASE-PCRS '
od -An -tx1 -v /tmp/source-pcrs | tr -d ' \n'
printf '\nWAY-RELEASE-EVENTLOG-BEGIN\n'
base64 /sys/kernel/security/tpm0/binary_bios_measurements
printf 'WAY-RELEASE-EVENTLOG-END\n'
read -r approved || fail 'offline enrolment input'
printf '%s' "$approved" | grep -Eq '^[0-9a-f]{64}$' || fail 'invalid enrolment digest'
printf 'WAYBOOT01\n%s\n' "$approved" > "$enrol"
chmod 600 "$enrol"
./way-auditlog link "$log" || fail 'link'
./way-auditlog collect "$log" > /tmp/source-collector.log 2>&1 &
collector=$!
./probe emit secure-source || fail 'source event'
# Up to 60 s: the quote is slow when other guests share the machine.
n=0
while [ "$n" -lt 600 ]; do
    if ./way-auditlog verify "$log" --live --boot-enrolment "$enrol" \
        --require-enrolled > /tmp/source-verify.log 2>&1 &&
        grep -q 'anchored=quoted' /tmp/source-verify.log; then
        break
    fi
    kill -0 "$collector" || fail 'collector stopped early'
    n=$((n + 1))
    sleep .1
done
[ "$n" -lt 600 ] || fail 'collector did not quote source'
kill -TERM "$collector"
wait "$collector" || fail 'collector shutdown'
./way-auditlog verify "$log" --live --boot-enrolment "$enrol" \
    --require-enrolled > /tmp/source-verify.log || fail 'source quote'
grep -q 'anchored=quoted' /tmp/source-verify.log || fail 'source not quoted'
sed -n 's/.*boot_key_sha256=\([0-9a-f]*\).*/\1/p' /tmp/source-verify.log > "$pinfile"
[ "$(wc -c < "$pinfile")" -eq 65 ] || fail 'AK pin'
./tpm-fault shutdown || fail 'TPM shutdown'
echo 'WAY-RELEASE PASS release enrolment quotes clean source'
