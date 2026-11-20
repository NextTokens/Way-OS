#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# A system trigger must never inherit the active account's authority or card.
set -eu
[ "$(id -u)" = 0 ] && [ -c /dev/way-consent ] && [ -d /way/payload ] || exit 2
fail() { echo "WAY-SEATS FAILED $*"; exit 1; }
tpm_pid=
finish() {
    rc=$?
    trap - EXIT
    # The TPM emulator goes last, once nothing more needs it: first the units that write audit
    # records stop, then the verifier waits until the module has anchored every record in the
    # TPM, and only then does the emulator end, and is waited for. Ended while records still
    # waited, the module's next anchoring met a gone chip ("TPM register 13 could not be
    # read"); left to the runner's hand-over, which stops every process left, the kernel's own
    # TPM shutdown waited out its 120 s on the stopped emulator ("Operation Timed out").
    systemctl stop way-loop way-w1-session way-w1-gate way-w1-plane way-w1-harmless >/dev/null 2>&1 || :
    if [ -n "$tpm_pid" ]; then
        if /usr/lib/way-w1/way-launch reader /usr/lib/way-w1/way-audit-verify --quiet --wait 5000 \
            >"$WAY_RESULTS/system-final-chain.log" 2>&1; then verified=0; else verified=$?; fi
        echo "way-audit-verify exit=$verified" >>"$WAY_RESULTS/system-final-chain.log"
        # Judged: records still waiting for the TPM (or a chain not whole) at the end fail the
        # test, unless it failed already.
        if [ "$verified" != 0 ] && [ "$rc" = 0 ]; then
            echo "WAY-SEATS FAILED the audit chain at the end: way-audit-verify exit $verified"
            rc=1
        fi
        kill "$tpm_pid" 2>/dev/null || :
        wait "$tpm_pid" 2>/dev/null || :
    fi
    exit "$rc"
}
trap finish EXIT
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-seats-tpm
chmod 755 /run/way-w1
cp /way/payload/bin/* /usr/lib/way-w1/
cp /way/payload/systemd/* /run/systemd/system/
sh /way/payload/agentic/install-guest.sh
cat >/etc/systemd/system/way-auditlog.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/usr/bin/true
RemainAfterExit=yes
UNIT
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
tpm_pid=$!
n=0; while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail TPM; sleep .1; done
systemctl daemon-reload
mkfifo -m 600 /run/way-w1/prompt-input
exec 3<>/run/way-w1/prompt-input
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-w1-session
n=0; until grep -q 'session uid=1001' /run/way-w1/prompt.log; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail session; sleep .1
done
systemctl start way-loop.service
[ "$(systemctl show way-loop.service -p ProtectHome --value)" = yes ] || fail 'loop home sandbox'
[ "$(systemctl show way-loop.service -p PrivateTmp --value)" = yes ] || fail 'loop tmp sandbox'
systemctl show way-loop.service -p InaccessiblePaths --value | grep -q /run/user || fail 'loop bus sandbox'
n=0; while [ ! -S /run/way-w1/way-events.sock ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || { journalctl -b -u way-loop.service --no-pager; fail loop; }; sleep .1
done
"$ag" event service.failed way-w1-harmless
n=0; until journalctl -b -u way-loop.service --no-pager >"$WAY_RESULTS/system-loop.log" &&
    grep -q 'step 2 refused (3)' "$WAY_RESULTS/system-loop.log"; do
    n=$((n+1)); [ "$n" -lt 120 ] || { cat "$WAY_RESULTS/system-loop.log"; fail worker; }; sleep .1
done
grep -q 'system worker Landlock refused /etc/passwd (EACCES)' "$WAY_RESULTS/system-loop.log" || fail 'worker confinement'
[ "$(wc -l </run/way-seats-starts)" = 1 ] || fail 'system trigger restarted target'
if grep -q 'prompt task=' /run/way-w1/prompt.log; then fail 'system trigger showed B a card'; fi
/usr/lib/way-w1/way-launch reader /usr/lib/way-w1/way-audit-verify --dump --wait 5000 \
    >"$WAY_RESULTS/system-chain.log" || fail chain
grep -Eq 'consent-issued subject=[0-9]+/61112/agent' "$WAY_RESULTS/system-chain.log" || fail 'system agent was not minted'
grep -q 'origin=system-trigger' "$WAY_RESULTS/system-chain.log" || fail 'system origin missing'
echo 'WAY-SEATS PASS B nominated; sandboxed loop; confined system trigger minted as 61112; no B card or restart; TPM chain'
