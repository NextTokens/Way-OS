#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# All privileged actions below happen only in the throwaway project guest.
set -eu
[ -c /dev/way-consent ] && [ -d /way/payload ] || exit 1
fail() { echo "WAY-AGENTIC FAILED $*"; exit 1; }
pids=
finish() {
    rc=$?
    trap - EXIT
    systemctl stop way-agentic-watch way-loop way-w1-session way-w1-gate way-w1-plane >/dev/null 2>&1 || :
    for p in $pids; do kill "$p" 2>/dev/null || :; done
    for p in $pids; do wait "$p" 2>/dev/null || :; done
    cp /run/way-w1/prompt.log "$WAY_RESULTS/prompt.log" 2>/dev/null || :
    journalctl -b -u 'way-*' --no-pager >"$WAY_RESULTS/services.log"
    exit "$rc"
}
trap finish EXIT
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-agentic-tpm
chmod 755 /run/way-w1
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/systemd/* /run/systemd/system/
sh /way/payload/agentic/install-guest.sh
install -d -m 755 /usr/lib/way-auditlog
install -m 755 /way/payload/agentic/way-auditlog /usr/lib/way-auditlog/
systemd-sysusers /way/payload/agentic/way-auditlog.sysusers
cp /way/payload/agentic/way-auditlog.service /run/systemd/system/
export WAY_RUNTIME_DIR=/run/way-w1 WAY_ACTION_CLIENT=/usr/lib/way-agentic/way-agentic
ag=/usr/lib/way-agentic/way-agentic
ai=/usr/lib/way-w1/ai
# Root-originated runbooks must also wait for this nominated card.
sed -i 's/--uid 61111/--uid 0/' /run/systemd/system/way-w1-session.service
cat > /usr/lib/way-w1/agentic-harmless <<'TARGET'
#!/bin/sh
printf 'started\n' >>/run/way-agentic-starts
if [ -e /run/way-agentic-fail ]; then exit 1; fi
exec /usr/lib/way-w1/way-launch ordinary /usr/bin/sleep infinity
TARGET
chmod 755 /usr/lib/way-w1/agentic-harmless
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Unit]
OnFailure=way-agentic-failed@way-w1-harmless.service
[Service]
ExecStart=/usr/lib/way-w1/agentic-harmless
NoNewPrivileges=yes
UNIT
/way/payload/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/payload/swtpm/lib \
 /way/payload/swtpm/swtpm chardev --vtpm-proxy --tpm2 --tpmstate dir=/run/way-agentic-tpm \
 --seccomp action=none >"$WAY_RESULTS/tpm.log" 2>&1 &
pids="$! $pids"
n=0; while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail TPM; sleep .1; done
chgrp way-auditlog /dev/tpmrm0
chmod 660 /dev/tpmrm0
systemctl daemon-reload
systemctl start way-auditlog
systemctl is-active --quiet way-auditlog || fail 'real audit collector'
mkfifo -m 600 /run/way-w1/prompt-input
exec 3<>/run/way-w1/prompt-input
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-w1-session
n=0; until grep -q 'session uid=0' /run/way-w1/prompt.log; do n=$((n+1)); [ "$n" -lt 100 ] || fail session; sleep .1; done
/usr/lib/way-w1/no-provider-broker >"$WAY_RESULTS/no-provider.log" 2>&1 &
pids="$! $pids"
/usr/lib/way-w1/way-askd >"$WAY_RESULTS/ask.log" 2>&1 &
pids="$! $pids"
n=0; while [ ! -S /run/way-w1/way-ask.sock ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail ask; sleep .1; done
if "$ai" why restart way-w1-harmless? >"$WAY_RESULTS/question.log"; then fail question; else [ "$?" = 3 ] || fail question; fi
grep -q '\[AI ERROR\] AI not configured\.' "$WAY_RESULTS/question.log" || fail question
[ "$(wc -l </run/way-agentic-starts)" = 1 ] || fail 'question executed'
if "$ai" 'restart way-w1-harmless; proc.kill 1' >"$WAY_RESULTS/injected.log"; then fail injected; else [ "$?" = 3 ] || fail injected; fi
if "$ai" "$(printf 'restart way-w1-harmless\033[2J')" >"$WAY_RESULTS/control.log" 2>&1; then fail controls; fi
long=$(head -c 3100 /dev/zero | tr '\000' x)
if "$ai" "restart $long" >"$WAY_RESULTS/long.log" 2>&1; then fail length; fi
[ "$(wc -l </run/way-agentic-starts)" = 1 ] || fail 'hostile request executed'
echo 'WAY-AGENTIC PASS questions and hostile input execute nothing'
wait_card() {
 n=0
 until [ "$(grep -c 'prompt task=' /run/way-w1/prompt.log || :)" -ge "$1" ]; do
  n=$((n+1)); [ "$n" -lt 150 ] || fail "missing card $1"; sleep .1
 done
}
"$ai" restart way-w1-harmless >"$WAY_RESULTS/action.log" 2>&1 &
client=$!; pids="$client $pids"
wait_card 1
[ "$(wc -l </run/way-agentic-starts)" = 1 ] || fail 'action before approval'
sleep .8; printf 'approve restart\n' >&3
wait "$client" || { cat "$WAY_RESULTS/action.log"; fail action; }
n=0; until [ "$(wc -l </run/way-agentic-starts)" = 2 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'restart count'; sleep .1; done
echo 'WAY-AGENTIC PASS ai exact action; real card; root requester; one systemd restart'
"$ag" loop /etc/way-agentic >"$WAY_RESULTS/loop.log" 2>&1 &
loop=$!; pids="$loop $pids"
n=0; while [ ! -S /run/way-w1/way-events.sock ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail loop; sleep .1; done
# The event socket is reachable; credentials, not DAC or a message uid, refuse it.
chmod 666 /run/way-w1/way-events.sock
if runuser -u nobody -- "$ag" event service.failed way-w1-harmless >"$WAY_RESULTS/forged.log" 2>&1; then fail 'unprivileged event'; fi
if grep -q 'required kernel rights unavailable' "$WAY_RESULTS/forged.log"; then
 echo 'WAY-AGENTIC PASS unprivileged system event stopped at rights check'
elif grep -q 'event refused (-13)' "$WAY_RESULTS/forged.log"; then
 echo 'WAY-AGENTIC PASS unprivileged system event refused by receiver'
else
 cat "$WAY_RESULTS/forged.log"; fail 'kernel peer refusal'
fi
# Fail the actual reviewed target. Its OnFailure job is the event producer.
touch /run/way-agentic-fail
systemctl restart way-w1-harmless || :
wait_card 2
rm /run/way-agentic-fail
[ "$(wc -l </run/way-agentic-starts)" = 3 ] || fail 'runbook bypassed card'
for attempt in 1 2 3; do
 if "$ag" event service.failed way-w1-harmless >"$WAY_RESULTS/throttle-$attempt.log" 2>&1; then fail throttle; fi
 grep -q 'event refused (-11)' "$WAY_RESULTS/throttle-$attempt.log" || fail 'wrong rate refusal'
done
sleep .8; printf 'approve restart\n' >&3
n=0; until [ "$(wc -l </run/way-agentic-starts)" = 4 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'trigger restart'; sleep .1; done
n=0; until grep -q '^output: cpu ' "$WAY_RESULTS/loop.log"; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'last runbook step'; sleep .1; done
sleep .5
[ "$(wc -l </run/way-agentic-starts)" = 4 ] || fail 'duplicate trigger effect'
echo 'WAY-AGENTIC PASS real failing unit; authenticated event; root runbook card; rate limit; one effect'
# The kernel-backed reader must start successfully and remain alive. PSI is
# read-only and no pressure is induced on the host (or fabricated in this test).
"$ag" watch >"$WAY_RESULTS/watch.log" 2>&1 &
watch=$!; pids="$watch $pids"
sleep 1
kill -0 "$watch" || { cat "$WAY_RESULTS/watch.log"; fail sources; }
/usr/lib/way-w1/agentic-refusals || fail 'native refusal stimulus'
n=0; until [ "$(grep -c '^output: cpu ' "$WAY_RESULTS/loop.log" || :)" -ge 2 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'audit refusal trigger'; sleep .1; done
echo 'WAY-AGENTIC PASS native audit refusal burst starts audited telemetry runbook'
psi_high() { awk '/^some / {split($2,a,"="); exit !(a[2]+0 >= 10.0)}' /proc/pressure/memory; }
pressure_start() {
 mkdir -p /sys/fs/cgroup/way-agentic-pressure
 printf '67108864\n' >/sys/fs/cgroup/way-agentic-pressure/memory.max
 printf '0\n' >/sys/fs/cgroup/way-agentic-pressure/memory.swap.max
 /usr/lib/way-w1/agentic-pressure /var/tmp/agentic-pressure-a 120 >"$WAY_RESULTS/pressure-a.log" 2>&1 &
 pressure_a=$!; pids="$pressure_a $pids"
 /usr/lib/way-w1/agentic-pressure /var/tmp/agentic-pressure-b 120 >"$WAY_RESULTS/pressure-b.log" 2>&1 &
 pressure_b=$!; pids="$pressure_b $pids"
}
pressure_stop() {
 kill "$pressure_a" "$pressure_b" 2>/dev/null || :
 wait "$pressure_a" 2>/dev/null || :
 wait "$pressure_b" 2>/dev/null || :
 rm -f /var/tmp/agentic-pressure-a /var/tmp/agentic-pressure-b
 rmdir /sys/fs/cgroup/way-agentic-pressure
}
baseline=$(grep -c '^output: cpu ' "$WAY_RESULTS/loop.log" || :)
pressure_start
n=0; until psi_high; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'PSI did not cross 10.0'; sleep .25; done
n=0; until [ "$(grep -c '^output: cpu ' "$WAY_RESULTS/loop.log" || :)" -ge "$((baseline+1))" ]; do
 n=$((n+1)); [ "$n" -lt 100 ] || fail 'pressure runbook did not finish'; sleep .1
done
if "$ag" event memory.pressure high >"$WAY_RESULTS/pressure-throttle.log" 2>&1; then fail 'pressure cooldown'; fi
grep -q 'event refused (-11)' "$WAY_RESULTS/pressure-throttle.log" || fail 'wrong pressure cooldown'
# The first high epoch lasts beyond the full 60-second rate window. Sampling
# every second makes a short synthetic spike insufficient for this assertion.
i=0; while [ "$i" -lt 65 ]; do
 psi_high || fail "PSI fell below threshold at sample $i"
 sleep 1; i=$((i+1))
done
[ "$(grep -c '^output: cpu ' "$WAY_RESULTS/loop.log" || :)" = "$((baseline+1))" ] || fail 'repeat effect during sustained pressure'
pressure_stop
n=0; while psi_high; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'PSI did not fall'; sleep .25; done
pressure_start
n=0; until [ "$(grep -c '^output: cpu ' "$WAY_RESULTS/loop.log" || :)" -ge "$((baseline+2))" ]; do
 n=$((n+1)); [ "$n" -lt 100 ] || fail 'pressure did not re-arm'; sleep .25
done
[ "$(grep -c '^output: cpu ' "$WAY_RESULTS/loop.log" || :)" = "$((baseline+2))" ] || fail 'pressure produced duplicate effect'
pressure_stop
echo 'WAY-AGENTIC PASS real PSI held above 10.0 for 65 s; one effect; cooldown; fall and rise re-armed once'
kill "$watch"; wait "$watch" || fail 'watch stop'
kill "$loop"; wait "$loop" || fail 'loop stop'
systemctl start way-loop.service || fail 'system loop service'
systemctl start way-agentic-watch.service || fail 'system watcher before user loops'
systemctl is-active --quiet way-agentic-watch.service || fail 'system watcher inactive before user loops'
sh /way/payload/user-test.sh
systemctl is-active --quiet way-auditlog || fail 'collector stopped during user cases'
test -s /var/lib/way-auditlog/audit.wal || fail 'collector wrote no audit records'
# Stop producers before taking the complete TPM-anchored snapshot.
systemctl stop way-loop way-w1-session way-w1-gate way-w1-plane
/usr/lib/way-w1/way-launch reader /usr/lib/way-w1/way-audit-verify --dump --wait 5000 >"$WAY_RESULTS/chain.log" || { tail -20 "$WAY_RESULTS/chain.log"; fail chain; }
grep -q 'way-audit: VERIFIED' "$WAY_RESULTS/chain.log" || fail 'chain not verified'
for key in wayloop.event.refused wayloop.event wayloop.fire wayloop.throttle wayloop.step.begin wayloop.step.end wayloop.run.end wayagent.consent.execute; do
 grep -q "$key" "$WAY_RESULTS/chain.log" || fail "missing chain event $key"
done
grep -E 'wayloop\.event\.refused.*uid=2002 loop_uid=2001 refused' "$WAY_RESULTS/chain.log" >/dev/null || fail 'missing B to A refusal on verified chain'
grep -E 'wayloop\.event\.refused.*uid=2001 loop_uid=2002 refused' "$WAY_RESULTS/chain.log" >/dev/null || fail 'missing A to B refusal on verified chain'
tail -8 "$WAY_RESULTS/chain.log"
echo 'WAY-AGENTIC PASS all steps and refusals on kernel chain; TPM VERIFIED'
