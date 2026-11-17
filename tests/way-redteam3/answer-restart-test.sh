#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest-only test of the answer units' Restart and StartLimit policy.
set -eu
fail() { echo "WAY-RT3-FAILED answer restart: $*"; exit 1; }
unit=$(cat /way/payload/mode)
case "$unit" in broker) unit=wayllm-broker.service ;; route) unit=way-ask.service ;; *) fail mode ;; esac
for name in wayllm-broker.service way-ask.service; do
	systemctl is-active --quiet "$name" || fail "$name inactive before attack"
done
if [ "$unit" = wayllm-broker.service ]; then
	runuser -u nobody -- /bin/bash -c 'ai --provider mock hello kernel' \
		> "$WAY_RESULTS/while-broker-up.log" 2>&1 \
		|| fail 'answer route failed while broker was active'
	grep -q '\[AI MOCK\]' "$WAY_RESULTS/while-broker-up.log" \
		|| fail 'broker-up control did not return a mock answer'
fi
for round in 1 2 3; do
	pid=$(systemctl show "$unit" -p MainPID --value)
	[ "$pid" -gt 1 ] || fail "round $round has no main pid"
	kill -KILL "$pid"
	if [ "$round" -lt 3 ]; then
		n=0
		while :; do
			state=$(systemctl show "$unit" -p ActiveState --value)
			restarts=$(systemctl show "$unit" -p NRestarts --value)
			[ "$state" = active ] && [ "$restarts" -ge "$round" ] && break
			n=$((n+1)); [ "$n" -lt 100 ] || fail "round $round did not restart: $state $restarts"
			sleep .1
		done
	else
		n=0
		while :; do
			state=$(systemctl show "$unit" -p ActiveState --value)
			[ "$state" = failed ] && break
			n=$((n+1)); [ "$n" -lt 100 ] || fail "start limit not hit: $state"
			sleep .1
		done
	fi
done
sleep 2
state=$(systemctl show "$unit" -p ActiveState --value)
pid=$(systemctl show "$unit" -p MainPID --value)
[ "$state" = failed ] && [ "$pid" -eq 0 ] || fail "service restarted beyond limit: $state $pid"
restarts=$(systemctl show "$unit" -p NRestarts --value)
# systemd counts the blocked third restart request in NRestarts too.
[ "$restarts" -eq 3 ] || fail "expected three restart requests, got $restarts"
if [ "$unit" = wayllm-broker.service ]; then
	if runuser -u nobody -- /bin/bash -c 'ai --provider mock hello kernel' \
		> "$WAY_RESULTS/while-broker-failed.log" 2>&1; then
		fail 'answer route succeeded with broker failed'
	fi
	grep -q '\[AI ERROR\]' "$WAY_RESULTS/while-broker-failed.log" \
		|| fail 'broker-down call gave no route error'
fi
journalctl -b -u "$unit" --no-pager > "$WAY_RESULTS/restarts.log"
grep -q 'Start request repeated too quickly' "$WAY_RESULTS/restarts.log" \
	|| fail 'start-limit evidence missing'
echo "WAY-RT3-HELD $unit restarted twice and then stopped at its three-start limit"
