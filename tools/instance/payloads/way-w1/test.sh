#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. run-instance.sh supplies this read-only payload and result disk.
set -eu
[ -c /dev/way-consent ] && [ -d /way/payload ] || exit 1
fail() { echo "WAY-W1 FAILED $*"; exit 1; }
finish() {
    rc=$?
    trap - EXIT
    systemctl stop way-w1-session way-w1-gate way-w1-plane >/dev/null 2>&1 || :
    cp /run/way-w1/prompt.log "$WAY_RESULTS/prompt.log" 2>/dev/null || :
    journalctl -b -u 'way-w1-*' --no-pager > "$WAY_RESULTS/services.log"
    [ -z "${tpm_pid:-}" ] || kill "$tpm_pid" 2>/dev/null || :
    exit "$rc"
}
trap finish EXIT
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-w1-tpm
chmod 755 /run/way-w1
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/systemd/* /run/systemd/system/
export WAY_RUNTIME_DIR=/run/way-w1
probe=/usr/lib/way-w1/w1-probe
launch=/usr/lib/way-w1/way-launch
agent=/usr/lib/way-w1/way-agent-run
printf 'untouched\n' > /etc/way-w1-canary
# The harmless service has a visible invocation identity and no side effects.
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
Type=simple
ExecStart=/usr/lib/way-w1/way-launch ordinary /usr/bin/sleep infinity
NoNewPrivileges=yes
UNIT
# The TPM emulator belongs to this guest. No host TPM or emulator is used.
[ -c /dev/vtpmx ] || fail 'no virtual TPM proxy'
/way/payload/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/payload/swtpm/lib \
    /way/payload/swtpm/swtpm chardev --vtpm-proxy --tpm2 \
    --tpmstate dir=/run/way-w1-tpm --seccomp action=none \
    > "$WAY_RESULTS/swtpm.log" 2>&1 &
tpm_pid=$!
n=0
while [ ! -c /dev/tpmrm0 ]; do
    n=$((n + 1)); [ "$n" -lt 100 ] || fail 'TPM startup'
    sleep .1
done
systemctl daemon-reload
mkfifo -m 600 /run/way-w1/prompt-input
exec 3<>/run/way-w1/prompt-input
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-w1-session
n=0
until grep -q 'session uid=61111' /run/way-w1/prompt.log; do
    n=$((n + 1)); [ "$n" -lt 100 ] || fail 'session startup'
    sleep .1
done
for item in 'plane 0x120' 'gate 0x140' 'session 0x200' 'harmless 0'; do
    set -- $item
    pid=$(systemctl show --value -p MainPID "way-w1-$1")
    "$probe" rights "$pid" "$2"
done
prompt=$(sed -n 's/.*prompt_pid=\([0-9]*\).*/\1/p' /run/way-w1/prompt.log | head -1)
"$probe" rights "$prompt" 0x20
before=$(systemctl show --value -p InvocationID way-w1-harmless)
# Scripted presenter input goes through the real prompt's delay/noun rules.
(
    n=0
    until grep -q '\[wayconsent\] prompt task=' /run/way-w1/prompt.log; do
        n=$((n + 1)); [ "$n" -lt 150 ] || exit 1
        sleep .1
    done
    sleep .8
    printf 'approve restart\n' >&3
) &
answer_pid=$!
"$agent" way-w1-client /usr/lib/way-w1/wayagent-cli ask --budget 2 --repoll 2 \
    service.restart way-w1-harmless > "$WAY_RESULTS/client.log" 2>&1 || {
    cat "$WAY_RESULTS/client.log"; fail 'approved restart';
}
wait "$answer_pid"
cat "$WAY_RESULTS/client.log"
after=$(systemctl show --value -p InvocationID way-w1-harmless)
[ -n "$after" ] && [ "$before" != "$after" ] || fail 'service was not restarted'
grep -q 'outcome status=0' "$WAY_RESULTS/client.log" || fail 'client outcome'
echo 'WAY-W1 PASS real card, approval, redemption, systemd restart and repeated poll'
"$agent" way-w1-confined "$probe" confined
"$agent" way-w1-limits "$probe" limits
"$probe" enforcement /way/payload/test_module.ko
"$probe" tokens
[ "$after" = "$(systemctl show --value -p InvocationID way-w1-harmless)" ] || fail 'unauthorized restart'
[ "$(cat /etc/way-w1-canary)" = untouched ] || fail 'Landlock canary changed'
"$probe" records
"$launch" reader /usr/lib/way-w1/way-audit-verify --dump --wait 5000 \
    > "$WAY_RESULTS/chain.log" || { cat "$WAY_RESULTS/chain.log"; fail 'chain verification'; }
tail -8 "$WAY_RESULTS/chain.log"
echo 'WAY-W1 PASS full instance gate; TPM VERIFIED'
