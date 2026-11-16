#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. Host runner boots twice with the same committed root disk.
set -eu
[ -c /dev/way ] && [ -c /dev/vtpmx ] && [ -d /way/payload ] || exit 1
fail() { echo "WAY-AUDITLOG FAILED $*"; exit 1; }
finish() {
    rc=$?
    trap - EXIT
    [ -z "${paused_pid:-}" ] || kill -CONT "$paused_pid" 2>/dev/null || :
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
# The collector keeps CAP_AUDIT_READ (37) and has given up CAP_AUDIT_WRITE (29).
collector=$(systemctl show -p MainPID --value way-auditlog)
for set in CapInh CapPrm CapEff CapAmb; do
    caps=$(sed -n "s/^$set:[[:space:]]*//p" "/proc/$collector/status")
    [ $(( 0x$caps >> 29 & 1 )) = 0 ] || fail "collector $set still has CAP_AUDIT_WRITE"
done
caps=$(sed -n 's/^CapEff:[[:space:]]*//p' "/proc/$collector/status")
[ $(( 0x$caps >> 37 & 1 )) = 1 ] || fail 'collector lost CAP_AUDIT_READ'
echo 'WAY-AUDITLOG ok collector holds CAP_AUDIT_READ only'
if [ ! -f /var/lib/way-auditlog/first-boot-done ]; then
    # A stopped collector keeps its journal lock while the kernel advances.
    # The first verifier must wait for collection; the second reaches its bound.
    "$verify" verify "$log" --live > "$WAY_RESULTS/pre-pause.log" || fail 'pre-pause verification'
    anchor_count() {
        "$probe" status | sed -n 's/.* anchors=\([0-9]*\) .*/\1/p'
    }
    wait_for_anchor() {
        old=$1
        n=0
        while [ "$(anchor_count)" -le "$old" ]; do
            n=$((n+1)); [ "$n" -lt 100 ] || fail 'kernel anchor while collector stopped'
            sleep .05
        done
    }
    paused_pid=$(systemctl show -p MainPID --value way-auditlog)
    first_anchor=$(anchor_count)
    kill -STOP "$paused_pid"
    "$probe" emit collector-paused-resume
    wait_for_anchor "$first_anchor"
    "$verify" verify "$log" --live > "$WAY_RESULTS/paused-resume.log" 2>&1 &
    verify_pid=$!
    sleep .3
    kill -CONT "$paused_pid"
    paused_pid=
    wait "$verify_pid" || { cat "$WAY_RESULTS/paused-resume.log"; fail 'live verifier did not wait for collector'; }
    grep -q 'way-auditlog: live check retrying;' "$WAY_RESULTS/paused-resume.log" || fail 'live verifier did not enter retry loop'
    grep -q 'way-auditlog: VERIFIED' "$WAY_RESULTS/paused-resume.log" || fail 'resumed collector verdict'
    paused_pid=$(systemctl show -p MainPID --value way-auditlog)
    second_anchor=$(anchor_count)
    kill -STOP "$paused_pid"
    "$probe" emit collector-paused-timeout
    wait_for_anchor "$second_anchor"
    rc=0
    started=$(date +%s)
    "$verify" verify "$log" --live > "$WAY_RESULTS/paused-timeout.log" 2>&1 || rc=$?
    elapsed=$(($(date +%s) - started))
    kill -CONT "$paused_pid"
    paused_pid=
    # A collector that holds its lock but never catches up is lag: exit 3, never a pass and
    # never the tamper failure (exit 1).
    [ "$rc" -eq 3 ] || { cat "$WAY_RESULTS/paused-timeout.log"; fail 'paused collector deadline verdict'; }
    grep -q 'inconclusive: collector lag' "$WAY_RESULTS/paused-timeout.log" || fail 'collector lag verdict not named'
    [ "$elapsed" -ge 4 ] || fail 'paused collector failed before retry deadline'
    grep -q 'journal_seq=.* kernel_head=.* pending=.* anchored=.* expected_pcr=.* live_pcr=' "$WAY_RESULTS/paused-timeout.log" || fail 'live failure lacked snapshot numbers'
    echo 'WAY-AUDITLOG PASS live verifier waits for collector and times out when stopped'
    # The image's way-audit-check, its unit and audit-check, unchanged but for the
    # unit's privilege drop (way-launch is not in this guest) and a no-op chain dump:
    # the walks must see the verifier's exit 3 and the lag verdict through them.
    # The chain dump stand-in exits with $1 (a dump that fails must fail the check).
    dump_status() {
        printf '#!/bin/sh\n# The kernel chain dump is not under test here.\nexit %s\n' "$1" \
            > /usr/lib/way-image/way-audit-verify
        chmod 755 /usr/lib/way-image/way-audit-verify
    }
    install_wrapper() {
        mkdir -p /usr/lib/way-image /run/way-image /run/systemd/system/way-image-audit.service.d
        cp /way/payload/image/audit-check /usr/lib/way-image/
        chmod 755 /usr/lib/way-image/audit-check
        dump_status 0
        cp /way/payload/image/way-image-audit.service /run/systemd/system/
        printf '[Unit]\nAfter=\n[Service]\nExecStart=\nExecStart=/usr/lib/way-image/audit-check\n' \
            > /run/systemd/system/way-image-audit.service.d/test.conf
        systemctl daemon-reload
    }
    remove_wrapper() {
        rm -rf /run/systemd/system/way-image-audit.service.d /run/systemd/system/way-image-audit.service
        systemctl daemon-reload
    }
    # Runs way-audit-check; requires exit status $1 and the line $2 in its output.
    wrapper_status() {
        rc=0
        sh /way/payload/image/way-audit-check > "$WAY_RESULTS/wrapper-$3.log" 2>&1 || rc=$?
        [ "$rc" -eq "$1" ] && grep -q -- "$2" "$WAY_RESULTS/wrapper-$3.log" ||
            { cat "$WAY_RESULTS/wrapper-$3.log"; fail "way-audit-check $3: status $rc, wanted $1 with '$2'"; }
    }
    install_wrapper
    sh /way/payload/image/way-audit-check > "$WAY_RESULTS/wrapper-verified.log" 2>&1 ||
        { cat "$WAY_RESULTS/wrapper-verified.log"; fail 'way-audit-check on a caught-up collector'; }
    grep -q 'way-auditlog: VERIFIED' "$WAY_RESULTS/wrapper-verified.log" || fail 'way-audit-check verdict'
    paused_pid=$(systemctl show -p MainPID --value way-auditlog)
    third_anchor=$(anchor_count)
    kill -STOP "$paused_pid"
    "$probe" emit collector-paused-wrapper
    wait_for_anchor "$third_anchor"
    rc=0
    sh /way/payload/image/way-audit-check > "$WAY_RESULTS/wrapper-lag.log" 2>&1 || rc=$?
    kill -CONT "$paused_pid"
    paused_pid=
    [ "$rc" -eq 3 ] || { cat "$WAY_RESULTS/wrapper-lag.log"; fail "way-audit-check lag status $rc"; }
    grep -q 'way-auditlog: INCONCLUSIVE' "$WAY_RESULTS/wrapper-lag.log" &&
        grep -q 'inconclusive: collector lag' "$WAY_RESULTS/wrapper-lag.log" &&
        grep -q '^way-auditlog: live check retrying;' "$WAY_RESULTS/wrapper-lag.log" &&
        ! grep 'live check retrying' "$WAY_RESULTS/wrapper-lag.log" |
            grep -qv '^way-auditlog: live check retrying;' ||
        { cat "$WAY_RESULTS/wrapper-lag.log"; fail 'way-audit-check did not show the lag verdict'; }
    # A refusal: a stopped collector's journal, the kernel past it, is stale (verifier exit 1).
    systemctl stop way-auditlog
    "$probe" emit collector-stopped-wrapper
    wrapper_status 1 'way-auditlog: FAILED' failed
    # A failing chain dump fails the unit: way-audit-check reports 1 and never a verdict.
    dump_status 4
    wrapper_status 1 'way-image-audit.service' dump-failed
    ! grep -q '^way-audit-check: exit=' "$WAY_RESULTS/wrapper-dump-failed.log" ||
        fail 'way-audit-check passed on a verifier status after a failed chain dump'
    dump_status 0
    systemctl start way-auditlog
    sleep 1
    remove_wrapper
    echo 'WAY-AUDITLOG PASS way-audit-check returns the verifier status (3 lag, 1 refusal, 1 failed dump) and shows its reasons'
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
    rc=0
    "$verify" verify "$log" --live > "$WAY_RESULTS/recovery.log" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail 'torn tail recovery verdict'
    grep -q 'recoveries=1' "$WAY_RESULTS/recovery.log" || fail 'recovery not reported'
    grep -q 'torn WAL tail recovered' "$WAY_RESULTS/recovery.log" || fail 'recovery reason not reported'
    # The same weak verdict through way-audit-check: exit 2 with its reason.
    install_wrapper
    wrapper_status 2 'torn WAL tail recovered' incomplete
    grep -q 'way-auditlog: INCOMPLETE/UNATTESTED' "$WAY_RESULTS/wrapper-incomplete.log" ||
        fail 'way-audit-check did not show the incomplete verdict'
    remove_wrapper
    echo 'WAY-AUDITLOG PASS way-audit-check returns 2 with the reasons of an incomplete journal'
    touch /var/lib/way-auditlog/first-boot-done
    echo 'WAY-AUDITLOG PASS wrap, restart, tamper, permissions and torn append; ready for second boot'
else
    "$probe" emit second-boot
    sleep 2
    systemctl stop way-auditlog
    rc=0
    "$verify" verify "$log" --live > "$WAY_RESULTS/two-boots.log" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { cat "$WAY_RESULTS/two-boots.log"; fail 'two boot recovery verdict'; }
    grep -q 'torn WAL tail recovered' "$WAY_RESULTS/two-boots.log" || fail 'prior boot recovery reason lost'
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
