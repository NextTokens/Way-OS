#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. Host runner boots twice with the same committed root disk.
set -eu
[ -c /dev/way ] && [ -c /dev/vtpmx ] && [ -d /way/payload ] || exit 1
fail() { echo "WAY-AUDITLOG FAILED $*"; exit 1; }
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
mkdir -p /usr/lib/way-auditlog /run/way-auditlog-tpm
cp /way/payload/bin/* /usr/lib/way-auditlog/
chmod 755 /usr/lib/way-auditlog/*
systemd-sysusers /way/payload/systemd/way-auditlog.sysusers
cp /way/payload/systemd/way-auditlog.service /run/systemd/system/
/way/payload/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/payload/swtpm/lib \
    /way/payload/swtpm/swtpm chardev --vtpm-proxy --tpm2 --tpmstate dir=/run/way-auditlog-tpm \
    --seccomp action=none > "$WAY_RESULTS/swtpm.log" 2>&1 &
tpm_pid=$!
n=0
while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'TPM startup'; sleep .1; done
chgrp way-auditlog /dev/tpmrm0
chmod 660 /dev/tpmrm0
systemctl daemon-reload
systemctl start way-auditlog
sleep 1
systemctl is-active --quiet way-auditlog || fail 'collector startup'
probe=/usr/lib/way-auditlog/probe
log=/var/lib/way-auditlog/audit.wal
verify=/usr/lib/way-auditlog/way-auditlog
"$probe" rights "$(systemctl show -p MainPID --value way-auditlog)"
if [ ! -f /var/lib/way-auditlog/first-boot-done ]; then
    "$probe" emit before-restart
    sleep 1
    # Abrupt death while the service is collecting; explicit stop avoids a
    # systemd restart racing the record emitted while it is down.
    systemctl kill --signal=SIGKILL --kill-whom=main way-auditlog
    systemctl stop way-auditlog
    "$probe" emit during-restart
    systemctl start way-auditlog
    "$probe" emit after-restart
    "$probe" many 5600
    "$probe" deny "$log"
    sleep 2
    systemctl stop way-auditlog
    "$verify" verify "$log" --live > "$WAY_RESULTS/first-verify.log" || { cat "$WAY_RESULTS/first-verify.log"; fail 'live verification'; }
    cat "$WAY_RESULTS/first-verify.log"
    python3 /way/payload/check.py check "$log" 1
    for mode in alter rehash forge truncate; do
        python3 /way/payload/check.py "$mode" "$log" "$WAY_RESULTS/$mode.wal"
        if [ "$mode" = forge ]; then
            rc=0
            "$verify" verify "$WAY_RESULTS/$mode.wal" > "$WAY_RESULTS/forge-offline.log" 2>&1 || rc=$?
            [ "$rc" -eq 1 ] || fail 'forged quoted chain was accepted offline'
            grep -q 'quote audit PCR does not match replayed chain\|quote signature, nonce or PCR digest mismatch' "$WAY_RESULTS/forge-offline.log" || fail 'quote did not catch forged history'
        fi
        rc=0
        "$verify" verify "$WAY_RESULTS/$mode.wal" --live > "$WAY_RESULTS/$mode.log" 2>&1 || rc=$?
        [ "$rc" -eq 1 ] || fail "$mode not detected"
        if [ "$mode" = forge ]; then
            grep -q 'quote audit PCR does not match replayed chain\|quote signature, nonce or PCR digest mismatch' "$WAY_RESULTS/$mode.log" || fail "$mode was not caught by quote"
        fi
        if [ "$mode" = truncate ]; then
            grep -q 'live TPM mismatch' "$WAY_RESULTS/$mode.log" || fail "$mode was not caught by TPM"
        fi
        echo "WAY-AUDITLOG PASS root $mode detected"
    done
    # A partial append is preserved, followed by an explicit recovery frame.
    printf 'WAYLOG01torn' >> "$log"
    systemctl start way-auditlog
    sleep 1
    systemctl stop way-auditlog
    "$verify" verify "$log" --live > "$WAY_RESULTS/recovery.log" || fail 'torn tail recovery'
    grep -q 'recoveries=1' "$WAY_RESULTS/recovery.log" || fail 'recovery not reported'
    touch /var/lib/way-auditlog/first-boot-done
    echo 'WAY-AUDITLOG PASS wrap, restart, tamper, permissions and torn append; ready for second boot'
else
    "$probe" emit second-boot
    sleep 2
    systemctl stop way-auditlog
    "$verify" verify "$log" --live > "$WAY_RESULTS/two-boots.log" || { cat "$WAY_RESULTS/two-boots.log"; fail 'two boot verification'; }
    cat "$WAY_RESULTS/two-boots.log"
    python3 /way/payload/check.py check "$log" 2
    echo 'WAY-AUDITLOG PASS prior records survived power cycle and new boot linked them'
    # Deliberately overrun the stopped reader. A restarted reader must retain a
    # precise sequence interval, plus the kernel's own drop/status counters.
    "$probe" many 5600
    systemctl start way-auditlog
    "$probe" flood 10000 > "$WAY_RESULTS/flood.log"
    cat "$WAY_RESULTS/flood.log"
    sleep 3
    systemctl stop way-auditlog
    rc=0
    "$verify" verify "$log" --live > "$WAY_RESULTS/gaps.log" || rc=$?
    [ "$rc" -eq 2 ] || { cat "$WAY_RESULTS/gaps.log"; fail 'gap verdict'; }
    dropped=$(sed -n 's/.*dropped=\([0-9]*\).*/\1/p' "$WAY_RESULTS/flood.log")
    python3 /way/payload/check.py gaps "$log" "$dropped"
    cat "$WAY_RESULTS/gaps.log"
    echo 'WAY-AUDITLOG PASS instance audit journal gate'
fi
