#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only as root inside the project QEMU guest.
set -eu
[ -c /dev/way ] && [ -c /dev/vtpmx ] && [ -d /way/payload ] || exit 1
fail() { echo "WAY-AUDITQUOTE FAILED $*"; exit 1; }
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
    /way/payload/swtpm/swtpm chardev --vtpm-proxy --tpm2 --tpmstate dir=/var/lib/way-auditquote/tpm \
    --seccomp action=none > "$WAY_RESULTS/swtpm.log" 2>&1 &
tpm_pid=$!
n=0
while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'TPM startup'; sleep .1; done
chgrp way-auditlog /dev/tpmrm0
chmod 660 /dev/tpmrm0
systemctl daemon-reload
systemctl start way-auditlog
sleep 2
systemctl is-active --quiet way-auditlog || { journalctl -b -u way-auditlog --no-pager | tail -30; fail 'collector startup'; }
probe=/usr/lib/way-auditlog/probe
log=/var/lib/way-auditlog/audit.wal
verify=/usr/lib/way-auditlog/way-auditlog
if [ ! -f /var/lib/way-auditquote/first-boot-done ]; then
    "$probe" emit first-boot
    sleep 2
    systemctl stop way-auditlog
    "$verify" verify "$log" --live > "$WAY_RESULTS/quoted.log" || { cat "$WAY_RESULTS/quoted.log"; fail 'first quote'; }
    grep -q 'anchored=quoted' "$WAY_RESULTS/quoted.log" || fail 'first boot quote verdict'
    pin=$(sed -n 's/.*ak_sha256=\([0-9a-f]*\).*/\1/p' "$WAY_RESULTS/quoted.log")
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/pinned.log" || fail 'offline pinned quote'
    grep -q 'anchored=quoted' "$WAY_RESULTS/pinned.log" || fail 'offline pin verdict'
    rc=0
    "$verify" verify "$log" > "$WAY_RESULTS/unpinned.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'untrusted offline key was promoted'
    for mode in forge other-key replay wrong-nonce; do
        python3 /way/payload/tamper.py "$mode" "$log" "$WAY_RESULTS/$mode.wal"
        rc=0
        "$verify" verify "$WAY_RESULTS/$mode.wal" --live > "$WAY_RESULTS/$mode.log" 2>&1 || rc=$?
        [ "$rc" -eq 1 ] || fail "$mode accepted"
        if [ "$mode" = other-key ]; then
            grep -q 'attestation key changed from live TPM' "$WAY_RESULTS/$mode.log" || fail 'foreign signed quote was not checked against live key'
            rc=0
            "$verify" verify "$WAY_RESULTS/$mode.wal" --ak-sha256 "$pin" > "$WAY_RESULTS/other-key-pinned.log" 2>&1 || rc=$?
            [ "$rc" -eq 1 ] || fail 'foreign key accepted against offline pin'
        fi
        if [ "$mode" = wrong-nonce ]; then
            grep -q 'quote signature, nonce or PCR digest mismatch' "$WAY_RESULTS/$mode.log" || fail 'wrong nonce was not checked'
        fi
        echo "WAY-AUDITQUOTE PASS $mode refused"
    done
    python3 /way/payload/tamper.py strip-quotes "$log" "$WAY_RESULTS/stripped.wal"
    "$verify" verify "$WAY_RESULTS/stripped.wal" --live > "$WAY_RESULTS/stripped-live.log" || fail 'stripped quote legacy live verdict'
    rc=0
    "$verify" verify "$WAY_RESULTS/stripped.wal" --live --require-quoted > "$WAY_RESULTS/stripped-strict.log" 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || fail 'stripped quotes accepted by strict policy'
    rc=0
    "$verify" verify "$log" --live --boot-pcr-sha256 0000000000000000000000000000000000000000000000000000000000000000 > "$WAY_RESULTS/wrong-boot-pin.log" 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || fail 'wrong boot PCR pin accepted'
    /usr/lib/way-auditlog/tpm-fault shutdown || fail 'TPM clean shutdown'
    touch /var/lib/way-auditquote/first-boot-done
    cat "$WAY_RESULTS/quoted.log"
    echo 'WAY-AUDITQUOTE PASS first boot quotes and tamper refusals'
else
    "$probe" emit second-boot
    sleep 2
    systemctl stop way-auditlog
    "$verify" verify "$log" --live > "$WAY_RESULTS/two-boots.log" || { cat "$WAY_RESULTS/two-boots.log"; fail 'two boot quote verification'; }
    [ "$(grep -c 'anchored=quoted' "$WAY_RESULTS/two-boots.log")" -eq 2 ] || fail 'both boots quoted'
    pin=$(sed -n 's/.*ak_sha256=\([0-9a-f]*\).*/\1/p' "$WAY_RESULTS/two-boots.log")
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/two-boots-pinned.log" || fail 'two boot offline pin'
    [ "$(grep -c 'anchored=quoted' "$WAY_RESULTS/two-boots-pinned.log")" -eq 2 ] || fail 'both boots pinned'
    first_reset=$(sed -n '1s/.*reset_count=\([0-9]*\).*/\1/p' "$WAY_RESULTS/two-boots.log")
    second_reset=$(sed -n '2s/.*reset_count=\([0-9]*\).*/\1/p' "$WAY_RESULTS/two-boots.log")
    [ "$second_reset" -gt "$first_reset" ] || fail 'resetCount did not increase'
    cat "$WAY_RESULTS/two-boots.log"
    echo 'WAY-AUDITQUOTE PASS persistent TPM key and two quoted boots'
    fault=/usr/lib/way-auditlog/tpm-fault
    "$fault" change-eps || fail 'TPM endorsement seed change'
    systemctl start way-auditlog
    "$probe" emit changed-key
    sleep 2
    systemctl stop way-auditlog
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/key-change.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'midboot key change lacked weak verdict'
    sed -n '2p' "$WAY_RESULTS/key-change.log" | grep -q 'shutdown=true' || fail 'midboot key change lost shutdown'
    grep -q 'anchored=recorded-unquoted' "$WAY_RESULTS/key-change.log" || fail 'midboot key change was promoted'
    "$fault" disable-endorsement || fail 'disable endorsement hierarchy'
    systemctl start way-auditlog
    "$probe" emit createprimary-refused
    sleep 2
    systemctl stop way-auditlog
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/createprimary-refused.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'CreatePrimary refusal lacked weak verdict'
    sed -n '2p' "$WAY_RESULTS/createprimary-refused.log" | grep -q 'shutdown=true' || fail 'CreatePrimary refusal lost shutdown'
    "$fault" extend13 || fail 'out-of-band PCR13 extension'
    systemctl start way-auditlog
    sleep 2
    systemctl stop way-auditlog
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/pcr-mismatch.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'PCR13 mismatch lacked weak verdict'
    grep -Eq 'pcr_mismatch=true|breaks=[1-9]' "$WAY_RESULTS/pcr-mismatch.log" || fail 'PCR13 divergence was not recorded'
    sed -n '2p' "$WAY_RESULTS/pcr-mismatch.log" | grep -q 'shutdown=true' || fail 'PCR13 mismatch lost shutdown'
    rc=0
    "$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/fault-strict.log" 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || fail 'faulty boot accepted as fully quoted'
    echo 'WAY-AUDITQUOTE PASS key change, CreatePrimary refusal, PCR13 mismatch and shutdown records'
fi
