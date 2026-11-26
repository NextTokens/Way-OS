#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boots the dev kernel in the small guest of tools/run-vm.sh once per case (and per repeat) and
# runs test.sh there, the case and the limiter's values on the kernel command line. The kernel
# log's rate limiter must follow its setting from the first record on (README.md says how each
# case shows it):
#   boot-allows, sysctl-allows, sysctl-negative, sysctl-noop
#       every check passes and tools/run-vm.sh prints PASS
#   boot-forbids, sysctl-rewrite, sysctl-lowraise, sysctl-stress
#       every check passes, QEMU ended with status 0, and the run fails on one fault alone: the
#       kernel's own notice of the copies it suppressed ("kauditd_printk_skb: N callbacks
#       suppressed", priority 4), once, with N the number test.sh says (what it sent less what
#       was copied), brought into the judged log by the hand-over's flush. This suite has no
#       entry in tools/kernel-log.allow.
#
# Usage: sh tests/way-ratelimit/run.sh    (in the heavy lane; it builds nothing there when
#                                          given WL_KERNEL_OUT or a current dev build)
#   WL_RATELIMIT_CASES    the cases, in order (default: all eight)
#   WL_RATELIMIT_BOOTS    boots of each case (default 1)
#   WL_RATELIMIT_SCRATCH  where the payload and each boot's output go (default local/tmp/way-ratelimit)
# Takes WL_KERNEL_SRC, or WL_KERNEL_OUT for a build that exists (see tools/kernel-out.sh);
# without them it builds the dev variant of linux/.
#   sh tests/way-ratelimit/run.sh --judge <scratch folder>
#       judges the boots' outputs a run left there again, as a run judges them, without a guest
#       (each <case>-<n>.out it holds, for the cases asked).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
JUDGE=
if [ "${1:-}" = --judge ]; then
    [ -d "${2:-}" ] || { echo "way-ratelimit: --judge needs the scratch folder of a run" >&2; exit 2; }
    JUDGE=$2
fi
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
if [ -z "$JUDGE" ]; then
    . "$WL/tools/kernel-out.sh"
    kernel_out dev
    export WL_KERNEL_OUT
fi
CASES=${WL_RATELIMIT_CASES:-boot-allows sysctl-allows boot-forbids sysctl-rewrite sysctl-negative sysctl-noop sysctl-lowraise sysctl-stress}
BOOTS=${WL_RATELIMIT_BOOTS:-1}
SCRATCH=${WL_RATELIMIT_SCRATCH:-$WL/local/tmp/way-ratelimit}
case "$BOOTS" in ''|*[!0-9]*|0) echo "way-ratelimit: WL_RATELIMIT_BOOTS must be a positive number" >&2; exit 2 ;; esac
if [ -n "$JUDGE" ]; then
    SCRATCH=$JUDGE
    BOOTS=100000
else
    mkdir -p "$SCRATCH"
    payload=$(WL_TEST_OUT="$SCRATCH/payload" sh "$WL/tests/way-ratelimit/build.sh")
    WL_GUEST_PAYLOAD="$payload" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" way-ratelimit
fi

wrong=0 runs=0
for case in $CASES; do
    case "$case" in
    boot-allows)    append='sysctl.kernel.printk_ratelimit=60 sysctl.kernel.printk_ratelimit_burst=400' want=pass ;;
    sysctl-allows)  append='' want=pass ;;
    boot-forbids)   append='sysctl.kernel.printk_ratelimit=60 sysctl.kernel.printk_ratelimit_burst=3' want=notice ;;
    sysctl-rewrite) append='' want=notice ;;
    sysctl-negative|sysctl-noop) append='' want=pass ;;
    sysctl-lowraise|sysctl-stress) append='' want=notice ;;
    *) echo "way-ratelimit: no case $case" >&2; exit 2 ;;
    esac
    n=1
    while [ "$n" -le "$BOOTS" ]; do
        out="$SCRATCH/$case-$n.out"
        if [ -n "$JUDGE" ]; then
            [ -f "$out" ] || break
        else
            WL_VM_APPEND="$append way.ratelimit=$case" sh "$WL/tools/run-vm.sh" way-ratelimit > "$out" 2>&1 || true
        fi
        # The runner's own verdict line (tools/run-vm.sh exits 0 exactly when it prints PASS).
        if grep -a -q '^run-vm: PASS (' "$out"; then verdict=pass; else verdict=fail; fi
        runs=$((runs + 1))
        grep -a '^WAY-RATELIMIT ' "$out" | sed "s/^/way-ratelimit: $case $n: /"
        why=
        if ! grep -a -q '^WAY-RATELIMIT case ' "$out"; then
            why="the test did not run: $(tail -n 3 "$out" | tr '\n' ' ')"
        elif grep -a -q '^WAY-RATELIMIT FAILED' "$out" || ! grep -a -q '^WAY-TEST exit=0' "$out"; then
            why="a check failed"
        elif [ "$want" = pass ] && [ "$verdict" != pass ]; then
            why="the run failed: $(grep -a '^judge-boot: ' "$out" | head -n 4 | tr '\n' ' ')"
        elif [ "$want" = notice ]; then
            # The one fault: the kernel's records of priority 0 to 4, one line, the notice, with
            # the count the test computed.
            # The console's lines end in a carriage return.
            expected=$(tr -d '\r' < "$out" | sed -n 's/^WAY-RATELIMIT expect suppressed=\([0-9]*\)$/\1/p' | tail -n 1)
            notices=$(grep -a -E '^judge-boot: way-ratelimit: +warning: ' "$out" || true)
            got=$(printf '%s\n' "$notices" | sed -n 's/.*warning: <4> \{0,1\}\[ *[0-9]*\.[0-9]*\] kauditd_printk_skb: \([0-9]*\) callbacks suppressed$/\1/p')
            if [ "$verdict" != fail ]; then
                why="the run passed: a flood beyond the burst raised no notice of suppressed copies"
            elif grep -a -q '^run-vm: QEMU ended with status ' "$out"; then
                why="QEMU did not end with status 0: $(grep -a '^run-vm: QEMU ended' "$out")"
            elif ! grep -a -q '^judge-boot: way-ratelimit: FAIL (1 faults)$' "$out" ||
                 ! grep -a -q '^judge-boot: way-ratelimit: .*a kernel record of priority 0 to 4 that the allow-list does not name$' "$out" ||
                 grep -a -q -E '^judge-boot: way-ratelimit: +(marker|splat): ' "$out" ||
                 [ "$(printf '%s\n' "$notices" | grep -c .)" != 1 ] || [ -z "$got" ]; then
                why="the run failed for another reason than one notice: $(grep -a '^judge-boot: ' "$out" | head -n 5 | tr '\n' ' ')"
            elif [ -z "$expected" ] || [ "$got" != "$expected" ]; then
                why="the notice says $got suppressed, the test counted ${expected:-nothing}"
            else
                echo "way-ratelimit: $case $n: the expected notice, $got suppressed: ${notices#judge-boot: way-ratelimit: }"
            fi
        fi
        if [ -n "$why" ]; then
            echo "way-ratelimit: $case $n: FAILED: $why ($out)"
            wrong=$((wrong + 1))
        else
            echo "way-ratelimit: $case $n: ok ($want)"
        fi
        n=$((n + 1))
    done
done
if [ "$wrong" -eq 0 ]; then
    echo "way-ratelimit: PASS ($runs boots, every one as expected)"
    exit 0
fi
echo "way-ratelimit: FAIL ($wrong of $runs boots not as expected)"
exit 1
