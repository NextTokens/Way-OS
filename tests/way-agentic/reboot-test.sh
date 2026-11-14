#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only inside the second throwaway instance boot.
set -eu
fail() { echo "WAY-AGENTIC FAILED reboot: $*"; exit 1; }
ag=/usr/lib/way-agentic/way-agentic
test -x "$ag" || fail 'agentic binary missing'
test -f /var/lib/way-agentic/rates.v1 || fail 'rate file missing'
mkdir -p /run/way-w1
chmod 755 /run/way-w1
export WAY_RUNTIME_DIR=/run/way-w1
"$ag" loop /etc/way-agentic >"$WAY_RESULTS/reboot-loop.log" 2>&1 &
loop=$!
trap 'kill "$loop" 2>/dev/null || :; wait "$loop" 2>/dev/null || :' EXIT
n=0; until test -S /run/way-w1/way-events.sock; do
 n=$((n+1)); test "$n" -lt 100 || { cat "$WAY_RESULTS/reboot-loop.log"; fail 'loop did not start'; }
 sleep .1
done
if "$ag" event memory.pressure high >"$WAY_RESULTS/reboot-event.log" 2>&1; then
 fail 'reboot cleared rate limit'
fi
grep -q 'event refused (-11)' "$WAY_RESULTS/reboot-event.log" || fail 'wrong reboot refusal'
if grep -q '^way-agentic: rate ' "$WAY_RESULTS/reboot-loop.log"; then fail 'rate state broke after reboot'; fi
grep -q '^boot ' /var/lib/way-agentic/rates.v1 || fail 'boot linkage missing'
echo 'WAY-AGENTIC PASS reboot retained rate limit with new boot linkage'
