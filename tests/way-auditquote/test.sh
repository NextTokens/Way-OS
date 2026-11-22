#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only as root inside the project QEMU guest.
set -eu
mode=$(cat /way/payload/mode 2>/dev/null || echo clean)
if [ "$mode" = replay-forge ]; then
    exec sh /way/payload/replay-forge.sh
fi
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
fault=/usr/lib/way-auditlog/tpm-fault
if [ "$mode" = replay-source ]; then
    "$probe" emit replay-source
    sleep 2
    systemctl stop way-auditlog
    "$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/replay-source.log" || fail 'source quote'
    sed -n 's/.*ak_sha256=\([0-9a-f]*\).*/\1/p' "$WAY_RESULTS/replay-source.log" > /var/lib/way-auditquote/ak-pin
    "$fault" shutdown || fail 'source TPM shutdown'
    echo 'WAY-AUDITQUOTE PASS source boot quoted before replay'
    exit 0
fi
if [ "$mode" = replay-verify ]; then
    "$probe" emit after-replay
    sleep 2
    systemctl stop way-auditlog
    grep -a -q 'replay-forged' "$log" || fail 'rewritten event missing'
    if grep -a -q 'replay-source' "$log"; then fail 'original event survived rewrite'; fi
    pin=$(cat /var/lib/way-auditquote/ak-pin)
    "$verify" verify "$log" --live --ak-sha256 "$pin" --require-quoted > "$WAY_RESULTS/replay-final.log" || {
        cat "$WAY_RESULTS/replay-final.log"; fail 'replayed history verdict';
    }
    [ "$(grep -c 'anchored=quoted' "$WAY_RESULTS/replay-final.log")" -eq 2 ] || fail 'both boots were not quoted'
    echo 'WAY-AUDITQUOTE GAP returned Way boot accepted rewritten quoted history'
    exit 0
fi
if [ "$mode" = crash ]; then
    "$probe" emit before-pcrs-crash
    sleep 2
    systemctl stop way-auditlog
    "$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/before-crash.log" || fail 'pre-crash quote'
    pin=$(sed -n 's/.*ak_sha256=\([0-9a-f]*\).*/\1/p' "$WAY_RESULTS/before-crash.log")
    python3 /way/payload/tamper.py truncate-after-pcrs "$log" "$log"
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/after-truncate.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'orphan PCRS did not load as weak'
    before=$(sed -n 's/.*checkpoints=\([0-9]*\).*/\1/p' "$WAY_RESULTS/after-truncate.log" | head -1)
    systemctl start way-auditlog
    "$probe" emit after-pcrs-crash
    sleep 2
    systemctl is-active --quiet way-auditlog || fail 'collector restart after orphan PCRS'
    systemctl stop way-auditlog
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/after-restart.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'orphan PCRS restart archive did not load'
    after=$(sed -n 's/.*checkpoints=\([0-9]*\).*/\1/p' "$WAY_RESULTS/after-restart.log" | head -1)
    [ "$after" -gt "$before" ] || fail 'no checkpoints after orphan PCRS'
    grep -q 'shutdown=true' "$WAY_RESULTS/after-restart.log" || fail 'orphan PCRS restart lost shutdown'
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" --require-quoted > "$WAY_RESULTS/orphan-strict.log" 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || fail 'orphan PCRS passed strict quote policy'
    echo 'WAY-AUDITQUOTE PASS orphan PCRS reload, further checkpoints and shutdown'
    exit 0
fi
if [ "$mode" = race ]; then
    "$probe" emit anchor-publication-race
    sleep 4
    dmesg | grep -q 'audit quote test: delaying anchor publication' || fail 'test-only kernel delay absent'
    systemctl stop way-auditlog
    "$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/race-quoted.log" || fail 'kernel anchor race weakened boot'
    grep -q 'anchored=quoted' "$WAY_RESULTS/race-quoted.log" || fail 'kernel anchor race lacked quoted verdict'
    grep -q 'pcr_mismatch=false' "$WAY_RESULTS/race-quoted.log" || fail 'kernel anchor race marked tamper'
    echo 'WAY-AUDITQUOTE PASS delayed kernel anchor remained fully quoted'
    exit 0
fi
if [ "$mode" != clean ]; then
    # TPM 2.0 Library, Part 1, the start-up sequences: TPM2_Startup(CLEAR) with no TPM2_Shutdown
    # before it, or after TPM2_Shutdown(CLEAR), is a TPM Reset: resetCount increments. After
    # TPM2_Shutdown(STATE) it is a TPM Restart: resetCount stays and restartCount increments.
    # normal-reset (the emulator stopped in order) and powerloss-reset (killed) send no
    # TPM2_Shutdown: the next boot is a TPM Reset and its quotes are accepted. restart-reset, the
    # negative control, sends TPM2_Shutdown(STATE): the next boot is a TPM Restart, within the same
    # reset, and the collector must refuse to quote it (two boots claiming quotes in one reset).
    case "$mode" in normal-reset|powerloss-reset|restart-reset) ;; *) fail 'invalid test mode' ;; esac
    if [ ! -f /var/lib/way-auditquote/first-boot-done ]; then
        "$probe" emit "$mode-first"
        sleep 2
        systemctl stop way-auditlog
        "$verify" verify "$log" --live > "$WAY_RESULTS/first-quote.log" || fail 'reset test first quote'
        grep -q 'anchored=quoted' "$WAY_RESULTS/first-quote.log" || fail 'reset test first boot unquoted'
        sed -n 's/.*ak_sha256=\([0-9a-f]*\).*/\1/p' "$WAY_RESULTS/first-quote.log" > /var/lib/way-auditquote/ak-pin
        "$fault" read-clock > /var/lib/way-auditquote/first-clock
        cp /var/lib/way-auditquote/first-clock "$WAY_RESULTS/first-clock.log"
        touch /var/lib/way-auditquote/first-boot-done
        if [ "$mode" = restart-reset ]; then
            "$fault" shutdown-state || fail 'restart test TPM2_Shutdown(STATE)'
        fi
        if [ "$mode" = powerloss-reset ]; then
            kill -KILL "$tpm_pid"
            wait "$tpm_pid" 2>/dev/null || :
            tpm_pid=
        fi
        if [ "$mode" = restart-reset ]; then
            echo "WAY-AUDITQUOTE PASS $mode first boot ended with TPM2_Shutdown(STATE)"
        else
            echo "WAY-AUDITQUOTE PASS $mode first boot without TPM2_Shutdown"
        fi
    else
        "$fault" read-clock > "$WAY_RESULTS/second-clock.log"
        first_reset=$(sed -n 's/reset_count=\([0-9]*\).*/\1/p' /var/lib/way-auditquote/first-clock)
        second_reset=$(sed -n 's/reset_count=\([0-9]*\).*/\1/p' "$WAY_RESULTS/second-clock.log")
        first_restart=$(sed -n 's/.*restart_count=\([0-9]*\).*/\1/p' /var/lib/way-auditquote/first-clock)
        second_restart=$(sed -n 's/.*restart_count=\([0-9]*\).*/\1/p' "$WAY_RESULTS/second-clock.log")
        if [ "$mode" = restart-reset ]; then
            [ "$second_reset" -eq "$first_reset" ] || fail 'a TPM Restart changed resetCount'
            [ "$second_restart" -gt "$first_restart" ] || fail 'TPM2_Shutdown(STATE) did not make the next boot a TPM Restart (restartCount)'
        else
            [ "$second_reset" -gt "$first_reset" ] || fail "a start-up without TPM2_Shutdown did not advance resetCount ($mode)"
        fi
        "$probe" emit "$mode-second"
        sleep 2
        systemctl stop way-auditlog
        pin=$(cat /var/lib/way-auditquote/ak-pin)
        rc=0
        "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/reset-verdict.log" || rc=$?
        verdict_rc=$rc
        if [ "$second_reset" -le "$first_reset" ]; then
            [ "$rc" -eq 2 ] || fail 'unchanged resetCount was accepted as quoted'
            sed -n '2p' "$WAY_RESULTS/reset-verdict.log" | grep -q 'anchored=recorded-unquoted' || fail 'resetCount refusal lacked weak verdict'
            journalctl -b -u way-auditlog --no-pager | grep -q 'quote reset count did not advance across boots' || fail 'collector did not refuse unchanged resetCount'
            rc=0
            "$verify" verify "$log" --live --require-quoted > "$WAY_RESULTS/reset-strict.log" 2>&1 || rc=$?
            [ "$rc" -eq 1 ] || fail 'unchanged resetCount passed strict policy'
        else
            [ "$rc" -eq 0 ] || fail 'advanced resetCount did not quote'
        fi
        sed -n '2p' "$WAY_RESULTS/reset-verdict.log" | grep -q 'shutdown=true' || fail 'resetCount refusal lost shutdown'
        echo "WAY-AUDITQUOTE PASS $mode resetCount $first_reset -> $second_reset verdict=$verdict_rc"
    fi
    exit 0
fi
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
            [ "$rc" -eq 2 ] || fail 'foreign key was not weakened against offline pin'
            grep -q 'anchored=recorded-unquoted' "$WAY_RESULTS/other-key-pinned.log" || fail 'foreign key promoted against offline pin'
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
    grep -q 'required quoted coverage is missing; journal_seq=.* kernel_head=.* pending=.* anchored=.* expected_pcr=.* live_pcr=' "$WAY_RESULTS/stripped-strict.log" || fail 'required quote failure lacked live snapshot'
    printf 'WAYBOOT01\n%s\n' '0000000000000000000000000000000000000000000000000000000000000000' > "$WAY_RESULTS/wrong-enrolment"
    rc=0
    "$verify" verify "$log" --live --boot-enrolment "$WAY_RESULTS/wrong-enrolment" > "$WAY_RESULTS/missing-boot-pcr.log" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail 'quoted boot without boot PCR digest was not weakened by enrolment'
    grep -q 'live verification incomplete/unattested: quoted boot has no boot PCR digest; journal_seq=.* kernel_head=.* pending=.* anchored=.* expected_pcr=.* live_pcr=' "$WAY_RESULTS/missing-boot-pcr.log" || fail 'weak live verdict lacked missing-digest reason and snapshot'
    rc=0
    "$verify" verify "$log" --live --require-enrolled --boot-enrolment "$WAY_RESULTS/wrong-enrolment" > "$WAY_RESULTS/missing-boot-pcr-strict.log" 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || fail 'boot without boot PCR digest passed strict enrolment policy'
    grep -q 'required enrolled quoted coverage is missing; journal_seq=.* kernel_head=.* pending=.* anchored=.* expected_pcr=.* live_pcr=' "$WAY_RESULTS/missing-boot-pcr-strict.log" || fail 'required enrolment failure lacked live snapshot'
    python3 /way/payload/tamper.py signed-boot-move "$log" "$WAY_RESULTS/signed-boot-move.wal"
    rc=0
    "$verify" verify "$WAY_RESULTS/signed-boot-move.wal" > "$WAY_RESULTS/signed-boot-move.log" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail 'signed boot PCR movement made archive unloadable'
    grep -q 'boot_pcr_moved=true' "$WAY_RESULTS/signed-boot-move.log" || fail 'signed boot PCR movement not reported'
    python3 /way/payload/tamper.py gap-swallows-anchor "$log" "$WAY_RESULTS/gap-anchor.wal"
    rc=0
    "$verify" verify "$WAY_RESULTS/gap-anchor.wal" > "$WAY_RESULTS/gap-anchor.log" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail 'gap over anchor made archive unloadable'
    grep -q 'intact=partial' "$WAY_RESULTS/gap-anchor.log" || fail 'gap over anchor was not weak'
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
    systemctl start way-auditlog
    previous_quotes=$(sed -n '2s/.*quotes=\([0-9]*\).*/\1/p' "$WAY_RESULTS/two-boots.log")
    n=0
    while :; do
        "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/before-quote-refusal.log" 2>&1 || :
        current_quotes=$(sed -n '2s/.*quotes=\([0-9]*\).*/\1/p' "$WAY_RESULTS/before-quote-refusal.log")
        [ -n "$current_quotes" ] && [ "$current_quotes" -gt "$previous_quotes" ] && break
        n=$((n+1)); [ "$n" -lt 20 ] || fail 'attestation key was not cached before Quote refusal'
        sleep .2
    done
    "$fault" disable-endorsement || fail 'disable endorsement for Quote refusal'
    "$probe" emit quote-refused
    sleep 2
    systemctl stop way-auditlog
    journalctl -b -u way-auditlog --no-pager | grep -q 'TPM command 0x00000158' || fail 'Quote command was not refused'
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/quote-refused.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'Quote refusal lacked weak verdict'
    sed -n '2p' "$WAY_RESULTS/quote-refused.log" | grep -q 'shutdown=true' || fail 'Quote refusal lost shutdown'
    before_retry=$(sed -n '2s/.*quotes=\([0-9]*\).*/\1/p' "$WAY_RESULTS/quote-refused.log")
    "$fault" enable-endorsement || fail 'reenable endorsement hierarchy'
    systemctl start way-auditlog
    "$probe" emit quote-recovered
    sleep 2
    systemctl stop way-auditlog
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/quote-recovered.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'earlier unquoted checkpoint was promoted'
    after_retry=$(sed -n '2s/.*quotes=\([0-9]*\).*/\1/p' "$WAY_RESULTS/quote-recovered.log")
    [ "$after_retry" -gt "$before_retry" ] || fail 'transient TPM refusal latched quoting off'
    "$fault" change-eps || fail 'TPM endorsement seed change'
    systemctl start way-auditlog
    "$probe" emit changed-key
    sleep 2
    systemctl stop way-auditlog
    rc=0
    "$verify" verify "$log" --ak-sha256 "$pin" > "$WAY_RESULTS/key-change.log" || rc=$?
    [ "$rc" -eq 2 ] || fail 'midboot key change lacked weak verdict'
    rc=0
    "$verify" verify "$log" --live > "$WAY_RESULTS/key-change-live.log" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail 'changed live key lacked weak verdict'
    grep -q 'live verification incomplete/unattested: attestation key changed from live TPM; journal_seq=' \
        "$WAY_RESULTS/key-change-live.log" || fail 'changed live key lacked reason'
    rc=0
    "$verify" verify "$log" --live --ak-sha256 0000000000000000000000000000000000000000000000000000000000000000 > "$WAY_RESULTS/key-change-wrong-pin.log" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail 'changed attestation key with wrong pin lacked weak live verdict'
    grep -q 'live verification incomplete/unattested: .*attestation key does not match supplied pin; journal_seq=.* kernel_head=.* pending=.* anchored=.* expected_pcr=.* live_pcr=' "$WAY_RESULTS/key-change-wrong-pin.log" || fail 'wrong attestation key pin lacked reason and snapshot'
    sed -n '1p' "$WAY_RESULTS/key-change.log" | grep -q 'anchored=quoted' || fail 'earlier boot lost its quoted verdict after key change'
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
    previous=$(sed -n '2s/.*checkpoints=\([0-9]*\).*/\1/p' "$WAY_RESULTS/key-change.log")
    current=$(sed -n '2s/.*checkpoints=\([0-9]*\).*/\1/p' "$WAY_RESULTS/createprimary-refused.log")
    [ "$current" -gt "$previous" ] || fail 'CreatePrimary refusal did not add checkpoints'
    journalctl -b -u way-auditlog --no-pager | grep -q 'TPM command 0x00000131 returned' || fail 'CreatePrimary was not refused'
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
