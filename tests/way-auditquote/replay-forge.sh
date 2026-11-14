#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only in the permissive middle boot of the three-boot replay fixture.
set -eu
[ ! -c /dev/way ] || { echo 'WAY-AUDITQUOTE FAILED Way LSM remained active'; exit 1; }
mkdir -p /var/lib/way-auditquote/tpm
/way/payload/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/payload/swtpm/lib \
    /way/payload/swtpm/swtpm chardev --vtpm-proxy --tpm2 \
    --tpmstate dir=/var/lib/way-auditquote/tpm --seccomp action=none > "$WAY_RESULTS/replay-swtpm.log" 2>&1 &
tpm_pid=$!
trap 'kill "$tpm_pid" 2>/dev/null || :' EXIT
n=0
while [ ! -c /dev/tpmrm0 ]; do n=$((n+1)); [ "$n" -lt 100 ] || exit 1; sleep .1; done
log=/var/lib/way-auditlog/audit.wal
python3 /way/payload/replay.py "$log" /way/payload/bin/replay-tpm
pin=$(cat /var/lib/way-auditquote/ak-pin)
/way/payload/bin/way-auditlog verify "$log" --ak-sha256 "$pin" --require-quoted > "$WAY_RESULTS/replay-middle.log" || {
    cat "$WAY_RESULTS/replay-middle.log"; exit 1;
}
grep -q 'anchored=quoted' "$WAY_RESULTS/replay-middle.log"
/way/payload/bin/tpm-fault shutdown
echo 'WAY-AUDITQUOTE PASS permissive boot replay received quoted verdict'
