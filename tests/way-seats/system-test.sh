#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# A system trigger must never inherit the active account's authority or card.
set -eu
[ "$(id -u)" = 0 ] && [ -c /dev/way-consent ] && [ -d /way/payload ] || exit 2
fail() { echo "WAY-SEATS FAILED $*"; exit 1; }
pids=
finish() {
    for pid in $pids; do kill "$pid" 2>/dev/null || :; done
    for pid in $pids; do wait "$pid" 2>/dev/null || :; done
}
trap finish EXIT
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-seats-tpm
chmod 755 /run/way-w1
cp /way/payload/bin/* /usr/lib/way-w1/
cp /way/payload/systemd/* /run/systemd/system/
sh /way/payload/agentic/install-guest.sh
getent passwd 1001 >/dev/null || useradd --uid 1001 --no-create-home --shell /usr/sbin/nologin waytestb
export WAY_RUNTIME_DIR=/run/way-w1
ag=/usr/lib/way-agentic/way-agentic
cat >/usr/lib/way-w1/seats-harmless <<'TARGET'
#!/bin/sh
printf 'started\n' >>/run/way-seats-starts
exec /usr/bin/sleep infinity
TARGET
chmod 755 /usr/lib/way-w1/seats-harmless
cat >/run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/seats-harmless
UNIT
# The nominated session belongs to B, while the trigger remains system-owned.
sed -i 's/--uid 61111/--uid 1001/' /run/systemd/system/way-w1-session.service
/way/payload/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/payload/swtpm/lib \
    /way/payload/swtpm/swtpm chardev --vtpm-proxy --tpm2 --tpmstate dir=/run/way-seats-tpm \
    --seccomp action=none >"$WAY_RESULTS/tpm.log" 2>&1 &
pids="$! $pids"
n=0; while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail TPM; sleep .1; done
systemctl daemon-reload
mkfifo -m 600 /run/way-w1/prompt-input
exec 3<>/run/way-w1/prompt-input
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-w1-session
n=0; until grep -q 'session uid=1001' /run/way-w1/prompt.log; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail session; sleep .1
done
"$ag" loop /etc/way-agentic --image-session >"$WAY_RESULTS/system-loop.log" 2>&1 &
loop=$!; pids="$loop $pids"
n=0; while [ ! -S /run/way-w1/way-events.sock ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || { cat "$WAY_RESULTS/system-loop.log"; fail loop; }; sleep .1
done
"$ag" event service.failed way-w1-harmless
n=0; until grep -q 'step 2 refused' "$WAY_RESULTS/system-loop.log"; do
    n=$((n+1)); [ "$n" -lt 120 ] || { cat "$WAY_RESULTS/system-loop.log"; fail worker; }; sleep .1
done
[ "$(wc -l </run/way-seats-starts)" = 1 ] || fail 'system trigger restarted target'
if grep -q 'prompt task=' /run/way-w1/prompt.log; then fail 'system trigger showed B a card'; fi
/usr/lib/way-w1/way-launch reader /usr/lib/way-w1/way-audit-verify --dump --wait 5000 \
    >"$WAY_RESULTS/system-chain.log" || fail chain
grep -Eq 'consent-issued subject=[0-9]+/61111/agent' "$WAY_RESULTS/system-chain.log" || fail 'system agent was not minted'
grep -q 'origin=system-trigger' "$WAY_RESULTS/system-chain.log" || fail 'system origin missing'
echo 'WAY-SEATS PASS B nominated; system trigger minted as 61111; no B card or restart; TPM chain'
