#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only in the disposable instance after the system event walk.
set -eu
[ "$(id -u)" = 0 ] && [ -c /dev/way-consent ] || exit 2
fail() { echo "WAY-AGENTIC FAILED users: $*"; exit 1; }
ag=/usr/lib/way-agentic/way-agentic
systemctl is-active --quiet way-auditlog || fail 'real audit collector missing'
cat >/etc/systemd/user/way-w1-harmless.service <<'UNIT'
[Unit]
Description=Guest user failure stimulus
OnFailure=way-user-failed@way-w1-harmless.service
[Service]
Type=oneshot
ExecStart=/usr/bin/false
UNIT
user_systemctl() {
    name=$1 uid=$2; shift 2
    runuser -u "$name" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" systemctl --user "$@"
}
for spec in waytesta:2001 waytestb:2002; do
    name=${spec%:*} uid=${spec#*:}
    useradd --uid "$uid" --user-group --create-home --shell /bin/bash "$name"
    loginctl enable-linger "$name"
    conf=/etc/way-agentic/users/$uid
    install -d -m 755 /etc/way-agentic/users
    install -d -o "$uid" -g "$uid" -m 700 "$conf"
    cat >"$conf/local-fault.trigger" <<'TRIGGER'
name = local-fault
event = service.failed
action = restart-failed-service
payload_key = SERVICE
filter = way-w1-harmless
risk_budget = 2
max_invocations = 1
window_seconds = 60
cooldown_seconds = 60
TRIGGER
    cat >"$conf/restart-failed-service.run" <<'BOOK'
name = restart-failed-service
risk_budget = 2
step.1 = service.restart ${SERVICE}
BOOK
    install -o "$uid" -g "$uid" -m 600 /usr/lib/way-agentic/examples/memory-pressure.trigger "$conf/"
    install -o "$uid" -g "$uid" -m 600 /usr/lib/way-agentic/examples/refusal-burst.trigger "$conf/"
    install -o "$uid" -g "$uid" -m 600 /usr/lib/way-agentic/examples/record-pressure.run "$conf/"
    chown "$uid:$uid" "$conf/local-fault.trigger" "$conf/restart-failed-service.run"
    chmod 600 "$conf/local-fault.trigger" "$conf/restart-failed-service.run"
done
for spec in waytesta:2001 waytestb:2002; do
    name=${spec%:*} uid=${spec#*:}
    n=0; until user_systemctl "$name" "$uid" daemon-reload >/dev/null 2>&1; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail "$name user manager"; sleep .1
    done
done
systemctl start way-user-loop@waytesta.service
systemctl start way-user-loop@waytestb.service
for uid in 2001 2002; do
    n=0
    until [ -S "/run/way-agentic/users/$uid/way-events.sock" ]; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail "user $uid endpoint"; sleep .1
    done
    [ "$(stat -c '%u %a' "/etc/way-agentic/users/$uid")" = "$uid 700" ] || fail "user $uid config owner"
    [ "$(stat -c '%u %a' "/var/lib/way-agentic/users/$uid/rates.v1")" = '0 600' ] || fail "user $uid state owner"
done
# Both credential layers refuse a message aimed at the other user's loop.
chmod 666 /run/way-agentic/users/2001/way-events.sock
if runuser -u waytestb -- "$ag" user-event 2001 service.failed way-w1-harmless >"$WAY_RESULTS/user-cross.log" 2>&1; then fail 'B sent A event'; fi
grep -q 'event refused (-13)' "$WAY_RESULTS/user-cross.log" || fail 'wrong cross-user event result'
chmod 600 /run/way-agentic/users/2001/way-events.sock
if runuser -u waytesta -- cat /etc/way-agentic/users/2002/restart-failed-service.run >"$WAY_RESULTS/user-file.log" 2>&1; then fail 'A read B config'; fi
chmod 666 /run/way-agentic/users/2002/way-events.sock
if runuser -u waytesta -- "$ag" user-event 2002 service.failed way-w1-harmless >"$WAY_RESULTS/user-cross.log" 2>&1; then fail 'A sent B event'; fi
grep -q 'event refused (-13)' "$WAY_RESULTS/user-cross.log" || fail 'wrong reverse cross-user event result'
chmod 600 /run/way-agentic/users/2002/way-events.sock
# The nominated prompt belongs to A. B's action cannot raise a card there.
systemctl stop way-w1-session.service
sed -i 's/--uid 0/--uid 2001/' /run/systemd/system/way-w1-session.service
systemctl daemon-reload
systemctl start way-w1-session.service
n=0; until grep -q 'session uid=2001' /run/way-w1/prompt.log; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'A session nomination'; sleep .1
done
cards=$(grep -c 'prompt task=' /run/way-w1/prompt.log || :)
if runuser -u waytestb -- /usr/lib/way-agentic/user-failed way-w1-harmless >"$WAY_RESULTS/user-unfailed.log" 2>&1; then fail 'unfailed unit accepted'; fi
user_systemctl waytestb 2002 start way-w1-harmless.service >/dev/null 2>&1 && fail 'B failure stimulus succeeded'
n=0; until journalctl -b -u way-user-loop@waytestb.service -o cat --no-pager | grep -q 'step 1 refused'; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'B worker refusal'; sleep .1
done
[ "$(grep -c 'prompt task=' /run/way-w1/prompt.log || :)" = "$cards" ] || fail 'B raised A card'
user_systemctl waytesta 2001 start way-w1-harmless.service >/dev/null 2>&1 && fail 'A failure stimulus succeeded'
n=0; until [ "$(grep -c 'prompt task=' /run/way-w1/prompt.log || :)" -gt "$cards" ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'A card'; sleep .1
done
sleep .8
printf 'approve restart\n' >&3
n=0; until [ "$(wc -l </run/way-agentic-starts)" -ge 5 ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'A reviewed effect'; sleep .1
done
for spec in waytesta:2001 waytestb:2002; do
    name=${spec%:*} uid=${spec#*:}
    if runuser -u "$name" -- "$ag" user-event "$uid" service.failed way-w1-harmless >"$WAY_RESULTS/user-rate-$uid.log" 2>&1; then fail "$name rate"; fi
    grep -q 'event refused (-11)' "$WAY_RESULTS/user-rate-$uid.log" || fail "$name rate code"
    grep -q '^trigger local-fault ' "/var/lib/way-agentic/users/$uid/rates.v1" || fail "$name state"
    journalctl -b -u "way-user-loop@$name.service" -o cat --no-pager | grep -q 'user worker Landlock refused /etc/passwd' || fail "$name confinement"
done
systemctl restart way-user-loop@waytesta.service
systemctl restart way-user-loop@waytestb.service
for spec in waytesta:2001 waytestb:2002; do
    name=${spec%:*} uid=${spec#*:}
    n=0; until [ -S "/run/way-agentic/users/$uid/way-events.sock" ]; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail "$name restarted endpoint"; sleep .1
    done
    if runuser -u "$name" -- "$ag" user-event "$uid" service.failed way-w1-harmless >"$WAY_RESULTS/user-restart-$uid.log" 2>&1; then fail "$name restart rate"; fi
    grep -q 'event refused (-11)' "$WAY_RESULTS/user-restart-$uid.log" || fail "$name restart code"
done
# A malicious config change is rejected on reload; the old rate remains live.
conf=/etc/way-agentic/users/2001
reload_refused() {
    before=$(journalctl -b -u way-user-loop@waytesta.service -o cat --no-pager | grep -c 'reload refused' || :)
    systemctl reload way-user-loop@waytesta.service
    n=0
    until [ "$(journalctl -b -u way-user-loop@waytesta.service -o cat --no-pager | grep -c 'reload refused' || :)" -gt "$before" ]; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail "$1 reload"; sleep .1
    done
}
ln -s /etc/way-agentic/users/2002/local-fault.trigger "$conf/bad.trigger"
reload_refused symlink
rm "$conf/bad.trigger"
cat >"$conf/bad.trigger" <<'TRIGGER'
name = bad
event = memory.pressure
action = record-pressure
max_invocations = 1
window_seconds = 60
cooldown_seconds = 60
TRIGGER
reload_refused wrong-owner
chown 2001:2001 "$conf/bad.trigger"
head -c 5000 /dev/zero | tr '\000' x >>"$conf/bad.trigger"
reload_refused oversized
rm "$conf/bad.trigger"
cat >"$conf/bad.run" <<'BOOK'
name = bad
step.1 = runbook bad
BOOK
cat >"$conf/bad.trigger" <<'TRIGGER'
name = bad
event = memory.pressure
action = bad
max_invocations = 1
window_seconds = 60
cooldown_seconds = 60
TRIGGER
chown 2001:2001 "$conf/bad.run" "$conf/bad.trigger"
reload_refused recursive
rm "$conf/bad.run" "$conf/bad.trigger"
systemctl reload way-user-loop@waytesta.service
# Native refusals are attributed by the kernel to A, never to B.
systemctl start way-agentic-watch.service
systemctl is-active --quiet way-agentic-watch.service || fail 'system watcher not active'
sleep .4
# A new loop has a brief interval between directory creation and bind.
install -d -m 711 /run/way-agentic/users/3080
sleep .5
[ -d /run/way-agentic/users/3080 ] || fail 'fresh user directory pruned'
touch -d '2 minutes ago' /run/way-agentic/users/3080
# More than 64 stale user directories must not terminate the system source.
for uid in $(seq 3000 3070); do
    install -d -m 711 "/run/way-agentic/users/$uid"
    touch -d '2 minutes ago' "/run/way-agentic/users/$uid"
done
n=0; until [ ! -d /run/way-agentic/users/3070 ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'stale user directories not pruned'; sleep .1
done
systemctl is-active --quiet way-agentic-watch.service || fail 'system watcher died on stale user directories'
runuser -u waytesta -- /usr/lib/way-w1/agentic-refusals || fail 'A native refusals'
n=0; until ! grep -q '^trigger refusal-burst - -$' /var/lib/way-agentic/users/2001/rates.v1; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'A refusal burst'; sleep .1
done
grep -q '^trigger refusal-burst - -$' /var/lib/way-agentic/users/2002/rates.v1 || fail 'B received A refusals'
# The same real PSI rise is offered once to each account and charged to each
# separate rate file. The earlier guest churn may still be above threshold
# when this watcher starts; in that case it already sent the rising signal.
if grep -q '^trigger memory-pressure - -$' /var/lib/way-agentic/users/2001/rates.v1 ||
   grep -q '^trigger memory-pressure - -$' /var/lib/way-agentic/users/2002/rates.v1; then
    n=0; while awk '/^some / {split($2,a,"="); exit !(a[2]+0 >= 10.0)}' /proc/pressure/memory; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail 'pressure did not fall'; sleep .25
    done
    mkdir -p /sys/fs/cgroup/way-agentic-pressure
    printf '67108864\n' >/sys/fs/cgroup/way-agentic-pressure/memory.max
    printf '0\n' >/sys/fs/cgroup/way-agentic-pressure/memory.swap.max
    /usr/lib/way-w1/agentic-pressure /var/tmp/agentic-user-pressure-a 25 >"$WAY_RESULTS/user-pressure-a.log" 2>&1 &
    pressure_a=$!
    /usr/lib/way-w1/agentic-pressure /var/tmp/agentic-user-pressure-b 25 >"$WAY_RESULTS/user-pressure-b.log" 2>&1 &
    pressure_b=$!
    n=0
    until ! grep -q '^trigger memory-pressure - -$' /var/lib/way-agentic/users/2001/rates.v1 &&
          ! grep -q '^trigger memory-pressure - -$' /var/lib/way-agentic/users/2002/rates.v1; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail 'shared pressure fanout'; sleep .25
    done
    kill "$pressure_a" "$pressure_b" 2>/dev/null || :
    wait "$pressure_a" 2>/dev/null || :
    wait "$pressure_b" 2>/dev/null || :
    rm -f /var/tmp/agentic-user-pressure-a /var/tmp/agentic-user-pressure-b
    rmdir /sys/fs/cgroup/way-agentic-pressure
fi
for uid in 2001 2002; do
    grep -q '^trigger memory-pressure - -$' "/var/lib/way-agentic/users/$uid/rates.v1" && fail "$uid missed pressure"
done
systemctl stop way-agentic-watch.service
systemctl stop way-user-loop@waytesta.service way-user-loop@waytestb.service
useradd --uid 2003 --user-group --create-home --shell /bin/bash waytestreuse
systemctl start way-user-loop@waytestreuse.service
systemctl stop way-user-loop@waytestreuse.service
userdel --remove waytestreuse
useradd --uid 2003 --user-group --create-home --shell /bin/bash waytestreuse
if systemctl start way-user-loop@waytestreuse.service >"$WAY_RESULTS/user-reuse.log" 2>&1; then
    fail 'reused UID inherited private rate state'
fi
grep -q 'account identity changed' "$WAY_RESULTS/user-reuse.log" || \
    journalctl -b -u way-user-loop@waytestreuse.service -o cat --no-pager | grep -q 'account identity changed' || fail 'reused UID refusal reason'
useradd --uid 2004 --user-group --create-home --shell /bin/bash waytestretry
install -d -o 2004 -g 2004 -m 700 /etc/way-agentic/users/2004
if systemctl start way-user-loop@waytestretry.service >"$WAY_RESULTS/user-retry-first.log" 2>&1; then
    fail 'empty config unexpectedly provisioned'
fi
test -f /home/waytestretry/.way-agentic-account || fail 'failed provision lost home binding'
test -f /var/lib/way-agentic/users/2004/account.v1 || fail 'failed provision lost state binding'
test ! -e /var/lib/way-agentic/users/2004/rates.v1 || fail 'failed provision wrote rates'
test -f /var/lib/way-agentic/users/2004/provisioning.v1 || fail 'failed provision lost retry marker'
test ! -e /var/lib/way-agentic/users/2004/provisioned.v1 || fail 'failed provision was sealed'
install -o 2004 -g 2004 -m 600 /usr/lib/way-agentic/examples/memory-pressure.trigger /etc/way-agentic/users/2004/
install -o 2004 -g 2004 -m 600 /usr/lib/way-agentic/examples/record-pressure.run /etc/way-agentic/users/2004/
systemctl start way-user-loop@waytestretry.service || fail 'provision retry did not start'
test -f /var/lib/way-agentic/users/2004/rates.v1 || fail 'provision retry omitted rates'
test "$(stat -c '%u %a' /var/lib/way-agentic/users/2004/provisioned.v1)" = '0 600' || fail 'provision marker not root-only'
systemctl is-active --quiet way-user-loop@waytestretry.service || fail 'retried user loop inactive'
systemctl stop way-user-loop@waytestretry.service
rm /var/lib/way-agentic/users/2004/rates.v1
systemctl start way-user-loop@waytestretry.service || fail 'lost rate file stopped loop'
n=0; until [ -S /run/way-agentic/users/2004/way-events.sock ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'locked user endpoint'; sleep .1
done
if runuser -u waytestretry -- "$ag" user-event 2004 memory.pressure high >"$WAY_RESULTS/user-lost-rate.log" 2>&1; then
    fail 'lost rate file admitted an event'
fi
grep -q 'event refused (-74)' "$WAY_RESULTS/user-lost-rate.log" || fail 'lost rate file refusal code'
test ! -e /var/lib/way-agentic/users/2004/rates.v1 || fail 'lost rate file silently recreated'
systemctl stop way-user-loop@waytestretry.service
# A pre-marker account with a lost rate file also reaches the locked loop.
rm /var/lib/way-agentic/users/2004/provisioned.v1
systemctl start way-user-loop@waytestretry.service || fail 'legacy lost rate file stopped loop'
n=0; until [ -S /run/way-agentic/users/2004/way-events.sock ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'legacy locked endpoint'; sleep .1
done
if runuser -u waytestretry -- "$ag" user-event 2004 memory.pressure high >"$WAY_RESULTS/user-legacy-lost-rate.log" 2>&1; then
    fail 'legacy lost rate file admitted an event'
fi
grep -q 'event refused (-74)' "$WAY_RESULTS/user-legacy-lost-rate.log" || fail 'legacy lost rate refusal code'
test ! -e /var/lib/way-agentic/users/2004/rates.v1 || fail 'legacy lost rate file silently recreated'
systemctl stop way-user-loop@waytestretry.service
echo 'WAY-AGENTIC PASS two private triggers, cross-user denial, own card, confinement, durable rates and scoped native/PSI events'
