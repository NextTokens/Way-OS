#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY: the host driver observes the real kiosk through QMP.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
fail() { echo "WAY-AUDITLOAD FAILED $*"; exit 1; }
finish() {
    rc=$?; trap - EXIT
    systemctl stop way-prompt way-auditlog >/dev/null 2>&1 || :
    cp /run/way-prompt/presenter.log "$WAY_RESULTS/" 2>/dev/null || :
    cp /var/lib/way-auditlog/audit.wal "$WAY_RESULTS/" 2>/dev/null || :
    journalctl -b -u way-auditlog --no-pager > "$WAY_RESULTS/collector.log" || :
    exit "$rc"
}
trap finish EXIT
wait_shown() {
    want=$1; n=0
    until [ "$(grep -c 'shown task=' /run/way-prompt/presenter.log 2>/dev/null || :)" -ge "$want" ]; do
        n=$((n+1)); [ "$n" -lt 600 ] || fail "card $want did not show"; sleep .05
    done
}
wait_restored() {
    n=0
    while [ -f /run/way-prompt/return ]; do
        n=$((n+1)); [ "$n" -lt 300 ] || fail 'desktop did not restore'; sleep .1
    done
}
head() { /usr/lib/way-auditlog/probe status | sed -n 's/.*head=\([0-9]*\).*/\1/p'; }
frames() { echo $(( $(stat -c %s /var/lib/way-auditlog/audit.wal) / 512 )); }
# The agents of one user share one audit pool (100 records at once, then 10 a
# second) and each batch of 70 from the producer acts for a user of its own. A
# later sample starts at the next batch: the users of an earlier one have just
# drawn on their pools and would be refused (EAGAIN) until those refill.
bulk_batch=0
sample_bulk() {
    label=$1 count=$2
    bulk_before=$(frames)
    bulk_start=$(date +%s%N)
    /usr/lib/way-auditlog/probe many "$count" "$bulk_batch" > "$WAY_RESULTS/$label-producer.txt" || fail "$label producer"
    bulk_batch=$((bulk_batch + (count + 69) / 70))
    n=0
    while :; do
        current=$(head)
        if python3 /way/payload/check.py "$log" "$current" > "$WAY_RESULTS/$label-catchup.txt" 2>&1; then break; fi
        n=$((n+1)); [ "$n" -lt 300 ] || { cat "$WAY_RESULTS/$label-catchup.txt"; fail "$label journal did not catch up"; }
        sleep .1
    done
    bulk_elapsed_ms=$((($(date +%s%N)-bulk_start)/1000000))
    bulk_frames=$(($(frames)-bulk_before))
    printf '%s_frames=%s %s_elapsed_ms=%s %s_frames_per_s_x10=%s\n' \
        "$label" "$bulk_frames" "$label" "$bulk_elapsed_ms" "$label" "$((bulk_frames*10000/bulk_elapsed_ms))" >> "$WAY_RESULTS/rates.txt"
}
mkdir -p /usr/lib/way-w1 /usr/lib/way-auditlog /run/way-w1 /run/way-prompt
cp /way/payload/bin/* /usr/lib/way-w1/
cp /way/payload/audit-bin/* /usr/lib/way-auditlog/
chmod 755 /usr/lib/way-w1/* /usr/lib/way-auditlog/*
systemd-sysusers /way/payload/way-auditlog.sysusers
cp /way/payload/systemd/* /run/systemd/system/
. /way/payload/account.sh
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do
    n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop startup'; sleep .25
done
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'desktop session'
sh /way/payload/prompt/install-guest.sh "$session"
usermod -a -G way-requesters way-auditlog
systemctl stop gdm3
loginctl terminate-user "$WAY_USER" || :
sleep 2
systemctl start gdm3
sleep 6
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'new desktop session'
printf '%s %s\n' "$session" "$WAY_UID" > /etc/way-prompt/desktop
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/way-launch ordinary /usr/bin/sleep infinity
NoNewPrivileges=yes
UNIT
systemctl daemon-reload
systemctl start way-auditlog way-w1-harmless way-w1-plane way-w1-gate way-prompt
systemctl is-active --quiet way-auditlog || fail 'collector startup'
sleep 2
export WAY_RUNTIME_DIR=/run/way-w1
agent=/usr/lib/way-w1/way-agent-run
cli=/usr/lib/way-w1/wayagent-cli
log=/var/lib/way-auditlog/audit.wal
echo "WAY-AUDITLOAD RUN $(cat /way/payload/run-id)"
# The normal launcher has a 30 s service limit. This test-only copy retains
# its confinement and lets the kernel's 120 s ticket reach its own expiry.
sed 's/RuntimeMaxSec=30/RuntimeMaxSec=150/' "$agent" > /run/way-auditload-long-agent
chmod 755 /run/way-auditload-long-agent
/run/way-auditload-long-agent way-auditload-long "$cli" ask --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/long-request.log" 2>&1 &
request=$!
wait_shown 1
start=$(date +%s)
before_head=$(head); before_frames=$(frames)
echo 'WAY-AUDITLOAD STEP long'
sleep 10
after_head=$(head); after_frames=$(frames)
printf 'shown_10s_records=%s shown_10s_frames=%s\n' "$((after_head-before_head))" "$((after_frames-before_frames))" > "$WAY_RESULTS/rates.txt"
sleep 100
systemctl is-active --quiet way-prompt-kiosk.service && [ -f /run/way-prompt/return ] || fail 'long card closed before its ticket deadline'
sleep 10
if wait "$request"; then fail 'expired card approved'; fi
elapsed=$(($(date +%s)-start))
[ "$elapsed" -ge 118 ] && [ "$elapsed" -le 135 ] || fail "long card lasted $elapsed seconds"
wait_restored
if [ -f /way/payload/measurement-only ]; then
    sample_bulk bulk 128
    cat "$WAY_RESULTS/rates.txt"
    echo "WAY-AUDITLOAD PASS baseline_long_card_s=$elapsed"
    exit 0
fi
for card in 1 2 3; do
    "$agent" "way-auditload-$card" "$cli" ask --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/card-$card.log" 2>&1 &
    request=$!
    wait_shown "$((card+1))"
    echo "WAY-AUDITLOAD STEP card-$card"
    if wait "$request"; then fail "card $card approved"; fi
    wait_restored
done
sample_bulk matched 128
sample_bulk bulk 2048
systemctl stop way-auditlog
final=$(head)
python3 /way/payload/check.py "$log" "$final" > "$WAY_RESULTS/final.txt" || fail 'final GAP or lag'
verify_rc=0
/usr/lib/way-auditlog/way-auditlog verify "$log" --live > "$WAY_RESULTS/verify.txt" 2>&1 || verify_rc=$?
[ "$verify_rc" -ne 3 ] || fail 'live verification inconclusive: collector lag'
[ "$verify_rc" -eq 2 ] && grep -q 'intact=yes' "$WAY_RESULTS/verify.txt" &&
    grep -q 'gaps=0' "$WAY_RESULTS/verify.txt" || fail 'journal structural verification'
cat "$WAY_RESULTS/rates.txt"
cat "$WAY_RESULTS/final.txt"
echo "WAY-AUDITLOAD PASS long_card_s=$elapsed cards=3 journal_caught_up=yes gap=0"
