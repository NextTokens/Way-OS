#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only in a signed Secure Boot test UKI with a private persistent disk/TPM.
set -eu
mode=$1
cd /way
. ./measured.sh
# secureboot-test.sh has printed this boot's registers and refused it if it was not measured.
# A failure prints what the verifier and the collector said: /tmp is gone afterwards.
fail() {
    echo "WAY-AUDITQUOTE FAILED Secure Boot replay: $*"
    way_show_logs /tmp/replay-*.log
    exit 1
}
[ -b /dev/vdb ] || fail 'private state disk missing'
mkdir -p /tmp/replay
mount -t ext4 /dev/vdb /tmp/replay || fail 'mount private state disk'
mkdir -p /tmp/replay/journal
chmod 700 /tmp/replay/journal
log=/tmp/replay/journal/audit.wal
pinfile=/tmp/replay/ak-pin
bootpinfile=/tmp/replay/boot-pin
enrolment=/tmp/replay/boot-enrolment
if [ "$mode" = source ] && [ -f "$pinfile" ]; then mode=return; fi
if [ "$mode" = middle ]; then
    [ ! -c /dev/way ] || fail 'permissive boot still has Way'
    ./secureboot-replay "$log" || fail 'forge and quote replay'
    grep -a -q 'secure-forged' "$log" || fail 'forged event absent'
    pin=$(cat "$pinfile")
    bootpin=$(cat "$bootpinfile")
    ./tpm-fault dump-boot-pcr > /tmp/replay-middle-pcrs || fail 'read permissive boot PCRs'
    middlepin=$(sha256sum /tmp/replay-middle-pcrs | cut -d' ' -f1)
    [ "$middlepin" != "$bootpin" ] || fail 'permissive UKI did not change boot measurements'
    printf 'WAYBOOT01\n%s\n' "$middlepin" > /tmp/replay/middle-own-enrolment
    ./way-auditlog verify "$log" --ak-sha256 "$pin" --boot-enrolment /tmp/replay/middle-own-enrolment --require-enrolled > /tmp/replay-middle-own-pin.log || fail 'fresh replay quote was not valid under its own measurements'
    grep -q 'anchored=quoted' /tmp/replay-middle-own-pin.log || fail 'fresh replay quote lacked quoted verdict'
    rc=0
    ./way-auditlog verify "$log" --ak-sha256 "$pin" > /tmp/replay-middle-unenrolled.log || rc=$?
    [ "$rc" -eq 2 ] || fail 'unenrolled Secure Boot quote was promoted'
    rc=0
    ./way-auditlog verify "$log" --ak-sha256 "$pin" --boot-enrolment "$enrolment" > /tmp/replay-middle.log || rc=$?
    [ "$rc" -eq 2 ] || fail 'permissive boot was not weakened by boot pin'
    grep -q 'anchored=recorded-unquoted' /tmp/replay-middle.log || fail 'permissive boot retained quoted verdict'
    rc=0
    ./way-auditlog verify "$log" --ak-sha256 "$pin" --boot-enrolment "$enrolment" --require-enrolled > /tmp/replay-middle-strict.log 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || fail 'strict pin accepted permissive boot'
    ./tpm-fault shutdown || fail 'middle TPM shutdown'
    echo 'WAY-AUDITQUOTE PASS pinned Secure Boot measurements caught permissive replay'
    exit 0
fi
[ -c /dev/way ] || fail 'Way boot missing'
./way-auditlog link "$log" || fail 'boot link'
./way-auditlog collect "$log" > /tmp/replay-collector.log 2>&1 &
collector=$!
if [ "$mode" = source ]; then ./probe emit secure-source || fail 'source event'
else ./probe emit secure-return || fail 'return event'; fi
sleep 3
kill -0 "$collector" || fail 'collector stopped early'
kill -TERM "$collector"
wait "$collector" || fail 'collector shutdown'
if [ "$mode" = source ]; then
    ./tpm-fault dump-boot-pcr > /tmp/replay/boot-pcrs || fail 'read source boot PCRs'
    bootpin=$(sha256sum /tmp/replay/boot-pcrs | cut -d' ' -f1)
    printf '%s\n' "$bootpin" > "$bootpinfile"
    printf 'WAYBOOT01\n%s\n' "$bootpin" > "$enrolment"
    ./way-auditlog verify "$log" --live --boot-enrolment "$enrolment" --require-enrolled > /tmp/replay-source.log || fail 'source quote'
    grep -q 'anchored=quoted' /tmp/replay-source.log || fail 'source not quoted'
    sed -n 's/.*boot_key_sha256=\([0-9a-f]*\).*/\1/p' /tmp/replay-source.log > "$pinfile"
    echo 'WAY-AUDITQUOTE PASS Secure Boot source quoted and boot PCRs pinned'
else
    pin=$(cat "$pinfile")
    bootpin=$(cat "$bootpinfile")
    rc=0
    ./way-auditlog verify "$log" --live --ak-sha256 "$pin" --boot-enrolment "$enrolment" > /tmp/replay-return.log || rc=$?
    [ "$rc" -eq 2 ] || fail 'returning Way boot did not expose forged predecessor'
    sed -n '1p' /tmp/replay-return.log | grep -q 'anchored=recorded-unquoted' || fail 'forged predecessor quoted'
    sed -n '2p' /tmp/replay-return.log | grep -q 'anchored=quoted' || fail 'returning Way boot was not quoted'
    rc=0
    ./way-auditlog verify "$log" --live --ak-sha256 "$pin" --boot-enrolment "$enrolment" --require-enrolled > /tmp/replay-return-strict.log 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || fail 'strict final verdict accepted replay'
    echo 'WAY-AUDITQUOTE PASS returning Way boot kept forged predecessor weak'
fi
./tpm-fault shutdown || fail 'Way TPM shutdown'
