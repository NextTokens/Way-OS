#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Control of the kernel log's room for Linux-audit records in the instance (wave 13, round 9).
#
# The instance runs no audit daemon, so the kernel copies every Linux-audit record to its log,
# under printk_ratelimit; tools/instance/boot.sh sets it to a one-second window with room for 400
# (sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400), the limiter on.
#   quiet  ordinary boots (WL_TOOLS_QUIET_BOOTS of them, default 5, 0 for none): each must
#          pass, its kernel log must hold every audit serial of the boot and no suppression
#          notice (tests/way-tools/audit-serials.py), and the hand-over's own flush record
#          of the rate limiter at its end (tools/guest/handover.c).
#   flood  after the boot has settled the payload loads 600 trivial AppArmor profiles at once
#          (one audit record each, more than the allowance in one window), waits for the next
#          window and loads one more: the kernel says how many copies it dropped
#          ("kauditd_printk_skb: N callbacks suppressed", priority 4), and the run must FAIL.
#   last   the same 600 loads as the payload's LAST act: it exits at once, nothing of its own
#          calls the limiter again. The hand-over's flush at the ending must bring the notice
#          into the judged log, and the run must FAIL (before round 11 it passed, its copies
#          lost unsaid).
#   last-judged  the same, before a judged normal shutdown (WL_INSTANCE_SHUTDOWN=judged).
#
# Usage: sh tests/way-tools/audit-flood-instance.sh
#   Boots the instance WL_TOOLS_QUIET_BOOTS + 1 times: run it in the heavy lane, after the
#   instance kernel is built (sh tools/kernel-variant.sh instance; nothing is built under the lane).
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/audit-flood-instance
QUIET=${WL_TOOLS_QUIET_BOOTS:-5}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
fail() { echo "audit-flood-instance: FAIL $*" >&2; exit 1; }
. tools/kernel-out.sh
kernel_out instance
export WL_KERNEL_OUT
stamp=$(sh tools/kernel-variant.sh --stamp instance) ||
    fail "the instance kernel is not built or not current: build it first, outside the heavy lane: sh tools/kernel-variant.sh instance"
[ "$stamp" = "$(cat "$WL_KERNEL_OUT/.way-stamp" 2>/dev/null)" ] ||
    fail "the instance kernel is not built or not current: build it first, outside the heavy lane: sh tools/kernel-variant.sh instance"
for case in quiet flood last; do
    rm -rf "${SCRATCH:?}/${case:?}"
    mkdir -p "$SCRATCH/$case"
done
cat > "$SCRATCH/quiet/run.sh" <<'TEST'
#!/bin/sh
sleep 5
echo "WAY-FLOOD ok an ordinary payload: nothing but the boot's own audit records"
exit 0
TEST
# The profiles: 600 trivial ones in one file, so that one apparmor_parser loads them at once.
profiles='i=0; : > /tmp/way-flood.profiles; while [ $i -lt 600 ]; do echo "profile way-flood-$i flags=(complain) { }" >> /tmp/way-flood.profiles; i=$((i + 1)); done'
printf '%s\n' '#!/bin/sh' "$profiles" 'sleep 10' \
    'apparmor_parser -a /tmp/way-flood.profiles || { echo "WAY-FLOOD FAILED apparmor_parser could not load the profiles"; exit 1; }' \
    'sleep 6' 'echo "profile way-flood-last flags=(complain) { }" > /tmp/way-flood.last' \
    'apparmor_parser -a /tmp/way-flood.last || { echo "WAY-FLOOD FAILED apparmor_parser could not load the last profile"; exit 1; }' \
    'sleep 1' 'echo "WAY-FLOOD ok loaded 601 profiles: 601 Linux-audit records"' 'exit 0' > "$SCRATCH/flood/run.sh"
printf '%s\n' '#!/bin/sh' "$profiles" 'sleep 10' 'echo "WAY-FLOOD ok loading 600 profiles as the last act"' \
    'apparmor_parser -a /tmp/way-flood.profiles || { echo "WAY-FLOOD FAILED apparmor_parser could not load the profiles"; exit 1; }' \
    'exit 0' > "$SCRATCH/last/run.sh"
# guest <case> [VAR=value]: boot it; the verdict in $verdict, the console in $log.
guest() {
    verdict=pass
    cp tools/instance/payloads/gate/bases "$SCRATCH/$1/bases"
    env ${2:-WL_TOOLS_NOTHING=} sh tools/instance/run-instance.sh "$SCRATCH/$1" > "$SCRATCH/$1.out" 2>&1 || verdict=fail
    log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p; s/^run-instance: FAIL.*see \(.*\)$/\1/p' "$SCRATCH/$1.out" | head -n 1)
    [ -n "$log" ] || fail "$1: the runner gave no verdict: $(tail -n 3 "$SCRATCH/$1.out")"
    log_dir=$(dirname -- "$log" && echo .)
    log_dir=${log_dir%?}; log_dir=${log_dir%?}
    log=$log_dir/serial.txt
    echo "audit-flood-instance: $1 judged $verdict ($log)"
    grep -a -q '^WAY-FLOOD ok' "$log" || fail "$1: the payload did not do its part: $(grep -a '^WAY-' "$log" | tail -n 3)"
    python3 tests/way-tools/audit-serials.py "$log" | sed 's/^/audit-flood-instance:   /' || true
    if grep -a -q "audit: type=1[14]0[07] .*way-handover-flush-" "$log"; then flushed=yes; else flushed=no; fi
    echo "audit-flood-instance:   the hand-over's flush record of the rate limiter at the end: $flushed"
}
n=1
while [ "$n" -le "$QUIET" ]; do
    guest quiet
    [ "$verdict" = pass ] || fail "quiet boot $n failed: $(grep 'judge-boot' "$SCRATCH/quiet.out" | head -n 4)"
    python3 tests/way-tools/audit-serials.py "$log" > /dev/null || fail "quiet boot $n: audit records were dropped"
    [ "$flushed" = yes ] || fail "quiet boot $n: no flush record of the rate limiter at its end"
    n=$((n + 1))
done
# expect_notice <case>: the run failed on the kernel's notice of dropped copies.
expect_notice() {
    [ "$verdict" = fail ] || fail "$1: a flood of audit records beyond the allowance passed the run"
    grep -q 'warning: <4> .*kauditd_printk_skb: [0-9]* callbacks suppressed' "$SCRATCH/$2.out" ||
        fail "$1 failed for another reason: $(grep 'judge-boot' "$SCRATCH/$2.out" | head -n 4)"
    grep 'warning: <4> .*kauditd_printk_skb' "$SCRATCH/$2.out" | sed 's/^/audit-flood-instance:   /'
}
guest flood
expect_notice flood flood
guest last
expect_notice last last
guest last WL_INSTANCE_SHUTDOWN=judged
expect_notice last-judged last
echo "audit-flood-instance: PASS ($QUIET ordinary boots kept every audit record and ended with the flush; a flood beyond the allowance, also as the last act and before a judged shutdown, raised the notice and failed the run)"
