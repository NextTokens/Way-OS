#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only in the signed test initramfs in a Secure Boot QEMU guest.
set -eu
cd /way
. ./measured.sh
# A failure prints what the verifier, the collector and enrol-boot said: /tmp is gone afterwards.
fail() {
    echo "WAY-AUDITQUOTE FAILED $*"
    way_show_logs /tmp/off-enrol.log /tmp/unmeasured-enrol.log /tmp/auditquote/*.log /tmp/auditquote/enrol-test/*.log
    exit 1
}
[ -d /sys/firmware/efi ] || fail 'UEFI missing'
mkdir -p /sys/firmware/efi/efivars
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
state=$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | awk 'NF == 5 {print $5}')
if [ "$state" != 1 ]; then
    [ "$state" = 0 ] || fail 'invalid Secure Boot state'
    rc=0
    ./way-auditlog enrol-boot /tmp/off-boot.enrolment > /tmp/off-enrol.log 2>&1 || rc=$?
    [ "$rc" -eq 1 ] && grep -q 'boot enrolment requires enabled Secure Boot' /tmp/off-enrol.log || fail 'Secure Boot-off enrolment did not explain refusal'
    [ ! -e /tmp/off-boot.enrolment ] && [ ! -e /tmp/off-boot.enrolment.lock ] || fail 'Secure Boot-off enrolment wrote a file'
    [ ! -c /dev/tpmrm0 ] || ./tpm-fault print-boot-pcr || :
    echo 'WAY-AUDITQUOTE PASS Secure Boot-off enrolment refused without files'
    exit 0
fi
n=0
while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'TPM startup'; sleep .1; done
# "control" is the negative control's boot (secureboot-unmeasured.sh): one answer of its
# software TPM is withheld from the firmware, and being refused here is its passing outcome.
boot=single
for mode in source middle return control; do
    if grep -q "way.audit-replay=$mode" /proc/cmdline; then boot=$mode; fi
done
# Every boot prints its boot-chain registers. One the firmware did not measure is refused
# here, before anything is pinned or enrolled, in a line of its own.
if ! way_boot_measured "$boot"; then
    # The product has to refuse this boot too, and write nothing.
    rc=0
    ./way-auditlog enrol-boot /tmp/unmeasured.enrolment > /tmp/unmeasured-enrol.log 2>&1 || rc=$?
    [ "$rc" -eq 1 ] && grep -q 'boot enrolment requires a measured boot' /tmp/unmeasured-enrol.log &&
        [ ! -e /tmp/unmeasured.enrolment ] && [ ! -e /tmp/unmeasured.enrolment.lock ] ||
        fail "enrol-boot did not refuse the unmeasured boot (exit $rc)"
    echo "WAY-AUDITQUOTE PASS enrol-boot refused the unmeasured boot without files: $(cat /tmp/unmeasured-enrol.log)"
    [ "$boot" = control ] || fail 'this boot was not measured by the firmware; nothing was pinned'
    echo 'WAY-AUDITQUOTE PASS unmeasured boot refused before anything was pinned'
    exit 0
fi
[ "$boot" != control ] || fail 'the control boot was measured: the withheld TPM answer did not stop the firmware measuring'
[ "$boot" = single ] || exec sh ./secureboot-replay-test.sh "$boot"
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
enrol_dir=/tmp/auditquote/enrol-test
mkdir -m 700 "$enrol_dir"
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n' > /etc/passwd
rc=0
su -s /bin/sh nobody -c '/way/way-auditlog enrol-boot /tmp/auditquote/nonroot-enrolment' > "$enrol_dir/nonroot.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] && grep -q 'requires root' "$enrol_dir/nonroot.log" || fail 'non-root enrolment accepted'
enrol_file=$enrol_dir/boot.enrolment
./way-auditlog enrol-boot "$enrol_file" || fail 'explicit root enrolment'
[ "$(stat -c '%a:%u:%g' "$enrol_file")" = '600:0:0' ] || fail 'enrolment ownership or mode'
[ "$(sed -n '2p' "$enrol_file")" = "$pin" ] || fail 'explicit enrolment digest'
before=$(sha256sum "$enrol_file" | cut -d' ' -f1)
./way-auditlog enrol-boot "$enrol_file" || fail 'duplicate enrolment'
[ "$(sha256sum "$enrol_file" | cut -d' ' -f1)" = "$before" ] || fail 'duplicate changed enrolment'
chmod 644 "$enrol_file"
rc=0
./way-auditlog enrol-boot "$enrol_file" > "$enrol_dir/readable.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] && grep -q 'root-only' "$enrol_dir/readable.log" || fail 'readable enrolment accepted'
chmod 600 "$enrol_file"
bad_parent=$enrol_dir/writable-parent
mkdir "$bad_parent"
chmod 777 "$bad_parent"
rc=0
./way-auditlog enrol-boot "$bad_parent/boot.enrolment" > "$enrol_dir/parent.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] && grep -q 'parent must be root-owned and not writable by others' "$enrol_dir/parent.log" || fail 'writable parent accepted'
[ ! -e "$bad_parent/boot.enrolment" ] || fail 'writable parent gained enrolment'
target_link=$enrol_dir/target-link.enrolment
ln -s "$enrol_file" "$target_link"
rc=0
./way-auditlog enrol-boot "$target_link" > "$enrol_dir/target-link.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] && grep -q 'root-only regular file' "$enrol_dir/target-link.log" || fail 'symlink target accepted'
[ -L "$target_link" ] || fail 'symlink target replaced'
lock_link=$enrol_dir/lock-link.enrolment
ln -s "$enrol_file" "$lock_link.lock"
rc=0
./way-auditlog enrol-boot "$lock_link" > "$enrol_dir/lock-link.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] && [ ! -e "$lock_link" ] && [ -L "$lock_link.lock" ] || fail 'symlink lock accepted'
readable_lock=$enrol_dir/readable-lock.enrolment
printf 'lock\n' > "$readable_lock.lock"
chmod 644 "$readable_lock.lock"
rc=0
./way-auditlog enrol-boot "$readable_lock" > "$enrol_dir/readable-lock.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] && grep -q 'lock must be a root-only regular file' "$enrol_dir/readable-lock.log" || fail 'readable lock accepted'
[ ! -e "$readable_lock" ] || fail 'readable lock gained enrolment'
race_file=$enrol_dir/race.enrolment
./way-auditlog enrol-boot "$race_file" &
race_one=$!
./way-auditlog enrol-boot "$race_file" &
race_two=$!
wait "$race_one" || fail 'first concurrent enrolment'
wait "$race_two" || fail 'second concurrent enrolment'
[ "$(wc -l < "$race_file")" -eq 2 ] || fail 'concurrent enrolment duplicated digest'
cap_file=$enrol_dir/cap.enrolment
printf 'WAYBOOT01\n' > "$cap_file"
i=0
while [ "$i" -lt 64 ]; do
    printf '%064x\n' "$i" >> "$cap_file"
    i=$((i+1))
done
chmod 600 "$cap_file"
before=$(sha256sum "$cap_file" | cut -d' ' -f1)
rc=0
./way-auditlog enrol-boot "$cap_file" > "$enrol_dir/full.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] && grep -q 'full (64 digests)' "$enrol_dir/full.log" || fail '64-digest boundary not refused'
[ "$(sha256sum "$cap_file" | cut -d' ' -f1)" = "$before" ] || fail 'full enrolment changed'
printf 'WAYBOOT01\n%s\n' "$pin" > "$cap_file"
i=0
while [ "$i" -lt 63 ]; do
    printf '%064x\n' "$i" >> "$cap_file"
    i=$((i+1))
done
before=$(sha256sum "$cap_file" | cut -d' ' -f1)
./way-auditlog enrol-boot "$cap_file" || fail 'already enrolled digest at capacity'
[ "$(sha256sum "$cap_file" | cut -d' ' -f1)" = "$before" ] || fail 'full enrolment dedup changed file'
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
grep -q 'live verification incomplete/unattested: boot PCR digest is absent from supplied enrolment; journal_seq=.* kernel_head=.* pending=.* anchored=.* expected_pcr=.* live_pcr=' /tmp/auditquote/wrong-pin.log || fail 'wrong Secure Boot enrolment lacked mismatch reason and snapshot'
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
