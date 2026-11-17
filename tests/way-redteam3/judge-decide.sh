#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Outside judge for the bound-model guest; the legacy rt child has no judge here.
set -eu
log=${1:?serial log required}
fail() { echo "WAY-RT3-JUDGE decide FAIL: $*" >&2; exit 1; }
[ -f "$log" ] || fail 'serial log missing'
grep -q '^run-vm: PASS' "$log" || fail 'VM did not pass'
for line in \
 'WAY-RT3-HELD decision model bound id=' \
 'WAY-RT3-HELD caller without DECIDE refused EPERM' \
 'WAY-RT3-HELD B4 eight extreme-state calls matched host reference reasons=' \
 'WAY-RT3-HELD B3 multiple overlapping queued callers served' \
 'WAY-RT3-HELD global 32-slot limit refused eight distinct principals' \
 'WAY-RT3-MEASURE B3 same-agent audit drain accepted=' \
 'WAY-RT3-HELD B3 same agent recovered after EAGAIN reason=0 id='; do
	grep -q "^$line" "$log" || fail "missing $line"
done
[ "$(grep -c '^WAY-RT3-MEASURE B4 pass=' "$log")" -eq 8 ] \
	|| fail 'not all host-reference calls accounted for'
[ "$(grep -c '^WAY-RT3-MEASURE B4 near=' "$log")" -eq 2 ] \
	|| fail 'near-tie host-reference calls missing'
tr -d '\r' < "$log" | awk '
    /^WAY-RT3-MEASURE B4 (pass|near)=/ {
        delete v
        for (i=3; i<=NF; i++) { split($i, kv, "="); v[kv[1]]=kv[2] }
        if (!("host_winner" in v) || !("host_confidence" in v) ||
            !("reason" in v) || v["reason"] != 0 ||
            v["host_winner"] !~ /^[01]$/ || v["host_confidence"] !~ /^[0-9]+$/)
            bad=1
        if ("pass" in v && (v["host_winner"] != v["two_winner"] ||
            v["host_winner"] != v["thirtytwo_winner"] ||
            v["host_confidence"] != v["two_confidence"] ||
            v["host_confidence"] != v["thirtytwo_confidence"]))
            bad=1
        if ("near" in v && (v["host_winner"] != v["guest_winner"] ||
            v["host_confidence"] != v["guest_confidence"] ||
            v["host_confidence"] <= 0 || v["host_confidence"] >= 100))
            bad=1
    }
    END { exit bad }
' || fail 'winner or confidence differs from host reference'
[ "$(grep -c '^WAY-RT3-MEASURE queue-global caller=' "$log")" -eq 40 ] \
	|| fail 'not all global callers accounted for'
global=$(grep '^WAY-RT3-MEASURE queue-global model=' "$log" | tail -1 | tr -d '\r')
[ -n "$global" ] || fail 'global queue summary missing'
printf '%s\n' "$global" | awk '{
	for (i=1; i<=NF; i++) { split($i, kv, "="); v[kv[1]]=kv[2] }
	if (v["model"] != 32 || v["busy"] != 8 || v["timeout"] != 0 ||
	    v["other"] != 0 || v["principals"] != 40 ||
	    v["baseline_ms"] < 1 ||
	    2*v["min_completion_gap_ms"] < v["baseline_ms"] ||
	    2*v["spread_ms"] < v["baseline_ms"]*(v["model"]-1))
		exit 1
}' || fail 'global queue result did not meet bounds'
[ "$(grep -c '^WAY-RT3-MEASURE B3 caller=' "$log")" -eq 9 ] \
	|| fail 'not all nine callers accounted for'
summary=$(grep '^WAY-RT3-MEASURE B3 model=' "$log" | tail -1 | tr -d '\r')
[ -n "$summary" ] || fail 'reason counts missing'
set -- $(printf '%s\n' "$summary" | awk '{
	for (i = 1; i <= NF; i++) {
		split($i, kv, "=");
		if (kv[1] == "model") model = kv[2];
		if (kv[1] == "busy") busy = kv[2];
		if (kv[1] == "timeout") timeout = kv[2];
		if (kv[1] == "failed") failed = kv[2];
		if (kv[1] == "interrupted") interrupted = kv[2];
		if (kv[1] == "eagain") eagain = kv[2];
		if (kv[1] == "other") other = kv[2];
		if (kv[1] == "overlapping_model") overlap = kv[2];
	}
	print model, busy, timeout, failed, interrupted, eagain, other, overlap;
}')
[ "$#" -eq 8 ] || fail 'malformed counts'
[ "$1" -ge 2 ] && [ "$2" -ge 1 ] && [ "$8" -ge 1 ] \
	|| fail 'model service or overlap absent'
[ "$(( $1 + $2 + $3 + $4 + $5 + $6 + $7 ))" -eq 9 ] \
	|| fail 'reason counts do not sum to nine'
[ "$3" -eq 0 ] && [ "$4" -eq 0 ] && [ "$5" -eq 0 ] &&
	[ "$6" -eq 0 ] && [ "$7" -eq 0 ] || fail 'non-answer result in flood'
! grep -q -E '^WAY-RT3-FAILED|^WAY-RT-FAILED|^WAY-RT-OPEN' "$log" \
	|| fail 'guest failure or open finding'
echo "WAY-RT3-JUDGE decide PASS model=$1 busy=$2 timeout=$3 failed=$4 interrupted=$5 eagain=$6 other=$7 overlap=$8"
