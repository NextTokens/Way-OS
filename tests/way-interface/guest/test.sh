#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. The shipping gate, plane and session as the W1 instance test starts them
# (tools/instance/payloads/way-w1/test.sh), then the independent client as an agent.
set -eu
[ -c /dev/way-consent ] && [ -d /way/payload ] || exit 1
fail() { echo "WAY-IFACE FAILED $*"; bad=1; }
bad=0
finish() {
    rc=$?
    trap - EXIT
    systemctl stop way-w1-session way-w1-gate way-w1-plane >/dev/null 2>&1 || :
    journalctl -b -u 'way-w1-*' --no-pager > "$WAY_RESULTS/services.log" 2>&1 || :
    [ -z "${tpm_pid:-}" ] || kill "$tpm_pid" 2>/dev/null || :
    exit "$rc"
}
trap finish EXIT
# Under /usr/lib/way-w1: the only place a confined agent may execute from
# (services/tools/way_agent_confine.h).
mkdir -p /usr/lib/way-w1/iface /run/way-w1 /run/way-w1-tpm
chmod 755 /run/way-w1
cp /way/payload/bin/* /usr/lib/way-w1/
cp -r /way/payload/ship /way/payload/old /usr/lib/way-w1/iface/
chmod -R 755 /usr/lib/way-w1
cp /way/payload/systemd/* /run/systemd/system/
export WAY_RUNTIME_DIR=/run/way-w1
agent=/usr/lib/way-w1/way-agent-run
[ -c /dev/vtpmx ] || { echo 'WAY-IFACE FAILED no virtual TPM proxy'; exit 1; }
/way/payload/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/payload/swtpm/lib \
    /way/payload/swtpm/swtpm chardev --vtpm-proxy --tpm2 \
    --tpmstate dir=/run/way-w1-tpm --seccomp action=none > "$WAY_RESULTS/swtpm.log" 2>&1 &
tpm_pid=$!
n=0
while [ ! -c /dev/tpmrm0 ]; do
    n=$((n + 1)); [ "$n" -lt 100 ] || { echo 'WAY-IFACE FAILED TPM startup'; exit 1; }
    sleep .1
done
systemctl daemon-reload
mkfifo -m 600 /run/way-w1/prompt-input
exec 3<>/run/way-w1/prompt-input
systemctl start way-w1-plane way-w1-gate way-w1-session
n=0
until grep -q 'session uid=61111' /run/way-w1/prompt.log 2>/dev/null; do
    n=$((n + 1)); [ "$n" -lt 100 ] || { echo 'WAY-IFACE FAILED session startup'; exit 1; }
    sleep .1
done
# The gate's socket must exist before a confined client starts: way_agent_confine() grants the
# connection by a rule on that socket file (services/tools/way_agent_confine.h), made at the start.
n=0
until [ -S /run/way-w1/wayagent.sock ]; do
    n=$((n + 1)); [ "$n" -lt 100 ] || { echo 'WAY-IFACE FAILED the gate socket did not appear'; exit 1; }
    sleep .1
done
i=0
client() { # client ship|old ARGS...: one run of the gate client as an agent, its lines shown
    i=$((i + 1))
    "$agent" "way-iface-$i" "/usr/lib/way-w1/iface/$1/gate_client" "$2" ${3:+"$3"} ${4:+"$4"} \
        > "$WAY_RESULTS/client-$i.out" 2>&1 || :
    sed "s/^/WAY-IFACE $1: /" "$WAY_RESULTS/client-$i.out"
    out=$WAY_RESULTS/client-$i.out
}
client ship ping
grep -q '^ping status=0 version=2 ' "$out" && echo 'WAY-IFACE ok the shipping gate serves ping at version 2' ||
    fail 'ping as shipped'
client ship list
grep -q '^list status=0 version=2 total=[1-9]' "$out" && echo 'WAY-IFACE ok the shipping gate lists its verbs' ||
    fail 'list as shipped'
client ship observe fs.list /usr/lib/way-w1/iface
if grep -q '^observe status=[-0-9]* version=2 ' "$out" && ! grep -q 'version mismatch' "$out"; then
    echo "WAY-IFACE ok the shipping gate answers an observe verb ($(grep -o 'status=[-0-9]*' "$out"))"
else
    fail 'observe as shipped'
fi
for what in ping list; do
    client old "$what"
    grep -q 'status=-1 .*error="version mismatch"' "$out" &&
        echo "WAY-IFACE ok the client built the old way is refused ($what: version mismatch)" ||
        fail "the old way was not refused ($what)"
done
client old observe fs.list /usr/lib/way-w1/iface
grep -q 'status=-1 .*error="version mismatch"' "$out" &&
    echo 'WAY-IFACE ok the client built the old way is refused (observe: version mismatch)' ||
    fail 'the old way was not refused (observe)'
[ "$bad" = 0 ] && echo 'WAY-IFACE PASS the independent client is served by the gate as shipped' || exit 1
