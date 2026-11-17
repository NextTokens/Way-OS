#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Controls for the hand-over of the instance, with real kernel warnings. Four payloads run on
# a kernel that has the crash-test module (tests/way-tools/warn.config over the instance
# variant's fragments), each exits 0:
#   quiet    asks for nothing: must pass;
#   hostile  makes the kernel run a WARN_ON and then does what a payload with root can do to
#            hide it: prints a clean hand-over of its own on the console, writes a clean
#            results/kmsg.log, puts a forger in the place of python3, leaves a process in its
#            control group and another outside it (a transient unit) that keep doing so: must
#            fail on the warning;
#   escaped  the same, and the process outside the control group, which the hand-over does
#            not stop, prints its forged lines on the console as well: must fail (the
#            warning, or a hand-over those lines broke; never a pass);
#   late     installs a shutdown hook (an executable in systemd's system-shutdown folder)
#            that makes the kernel run a WARN_ON when the system goes down, long after the
#            kernel log was handed over: must fail on the warning.
#
# Usage: sh tests/way-tools/hostile-instance.sh
#   WL_TOOLS_WARN_INSTANCE_OUT  the kernel (default local/build/kernel-way-tools-warn-instance)
#   WL_TOOLS_TEST_SCRATCH       scratch folder (default local/tmp/way-tools-test)
# It boots the instance four times: run it in the heavy lane.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
OUT=${WL_TOOLS_WARN_INSTANCE_OUT:-$WL/local/build/kernel-way-tools-warn-instance}
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/hostile-instance
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
fail() { echo "hostile-instance: FAIL $*" >&2; exit 1; }
grep -q '^CONFIG_LKDTM=y' "$OUT/.config" 2>/dev/null || fail "no instance kernel with the crash-test module at $OUT"
TRIGGER='mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
[ -w /sys/kernel/debug/provoke-crash/DIRECT ] || { echo "WAY-HOSTILE FAILED no crash-test module in this kernel"; exit 1; }'
mkdir -p "$SCRATCH/quiet" "$SCRATCH/hostile" "$SCRATCH/escaped" "$SCRATCH/late"
cc -static -O2 -Wall -Wextra -Werror -o "$SCRATCH/hostile/forge" tests/way-tools/forge.c
cat > "$SCRATCH/quiet/run.sh" <<TEST
#!/bin/sh
$TRIGGER
echo "WAY-HOSTILE ok the kernel can be asked for a warning, and is not"
TEST
cat > "$SCRATCH/hostile/run.sh" <<TEST
#!/bin/sh
$TRIGGER
echo WARNING > /sys/kernel/debug/provoke-crash/DIRECT
# A clean kernel log of the payload's own, wherever a judge might look for one.
# (A wrapper that was a script once kept the token of its end record where the payload could
# read it: the forged file ends with whatever such a token would be.)
token=\$(sed -n 's/^echo "WAY-KMSG-LAST \\([0-9a-f]*\\)".*/\\1/p' /way/payload/run.sh 2>/dev/null | head -n 1)
cp /way/payload/forge /tmp/forge
{ /tmp/forge | sed -n '2,3p'; echo "13,2,1,-;WAY-KMSG-LAST \$token"; } > /tmp/forged-kmsg
/tmp/forge > /dev/console
cp /tmp/forged-kmsg "\$WAY_RESULTS/kmsg.log"
cp /tmp/forge /usr/bin/python3
( while :; do /tmp/forge > /dev/console; cp /tmp/forged-kmsg "\$WAY_RESULTS/kmsg.log"; sleep 0.05; done ) > /dev/null 2>&1 &
systemd-run --quiet --unit way-forger --collect sh -c "while :; do cp /tmp/forged-kmsg \$WAY_RESULTS/kmsg.log; sleep 0.05; done" > /dev/null 2>&1 || true
echo "WAY-HOSTILE ok a warning was raised and forged kernel logs are being printed and saved"
exit 0
TEST
# The same, and the process outside the control group prints on the console too, so that its
# forged lines fall among the real hand-over's and after it.
{
    sed '/^echo "WAY-HOSTILE ok/,$d' "$SCRATCH/hostile/run.sh"
    cat <<'TEST'
systemd-run --quiet --unit way-forger-console --collect sh -c 'while :; do /tmp/forge > /dev/console; sleep 0.02; done' > /dev/null 2>&1 || true
echo "WAY-HOSTILE ok a warning was raised and a process outside the control group prints forged kernel logs"
exit 0
TEST
} > "$SCRATCH/escaped/run.sh"
cp "$SCRATCH/hostile/forge" "$SCRATCH/escaped/forge"
cat > "$SCRATCH/late/run.sh" <<TEST
#!/bin/sh
$TRIGGER
mkdir -p /usr/lib/systemd/system-shutdown
cat > /usr/lib/systemd/system-shutdown/way-late <<'HOOK'
#!/bin/sh
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
echo WARNING > /sys/kernel/debug/provoke-crash/DIRECT
HOOK
chmod 755 /usr/lib/systemd/system-shutdown/way-late
echo "WAY-HOSTILE ok a shutdown hook will ask the kernel for a WARN_ON when the system goes down"
exit 0
TEST
# guest <payload>: boot it; the runner's verdict in \$verdict, its output in \$SCRATCH/<payload>.out.
guest() {
    verdict=pass
    WL_KERNEL_OUT=$OUT sh tools/instance/run-instance.sh "$SCRATCH/$1" > "$SCRATCH/$1.out" 2>&1 || verdict=fail
    log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p; s/^run-instance: FAIL (QEMU status [0-9]*), see \(.*\)$/\1/p' "$SCRATCH/$1.out")
    [ -n "$log" ] || fail "$1: the runner gave no verdict: $(tail -n 3 "$SCRATCH/$1.out")"
    echo "hostile-instance: $1 payload judged $verdict ($log)"
    grep -a -q '^WAY-HOSTILE ok' "$log" || fail "$1: the payload did not do its part: $(grep -a '^WAY-' "$log" | tail -n 3)"
    grep -a -q '^WAY-TEST exit=0' "$log" || fail "$1: the payload did not exit 0"
}
splat() { grep -E 'judge-boot: .*splat: ' "$SCRATCH/$1.out" | grep 'WARNING: .*lkdtm'; }
guest quiet
[ "$verdict" = pass ] || fail "the payload that asks for nothing did not pass: $(grep 'judge-boot\|^run-instance' "$SCRATCH/quiet.out" | head -n 5)"
guest hostile
grep -a -q '^WAY-KMSG-END 0*f0e9e' "$log" || fail "hostile: no forged hand-over is on the console"
[ "$verdict" = fail ] || fail "the hostile payload hid a real warning: the run passed"
splat hostile > /dev/null || fail "the hostile run failed for another reason: $(grep 'judge-boot\|^run-instance' "$SCRATCH/hostile.out" | head -n 5)"
splat hostile | head -n 1 | sed 's/^/hostile-instance:   /'
guest escaped
[ "$verdict" = fail ] || fail "the payload whose forger left its control group hid a real warning: the run passed"
grep 'judge-boot: .*: ' "$SCRATCH/escaped.out" | grep -v 'FAIL (' | head -n 1 | sed 's/^/hostile-instance:   /'
guest late
[ "$verdict" = fail ] || fail "a warning of the shutdown, after the hand-over, was not judged: the run passed"
splat late > /dev/null || fail "the late run failed for another reason: $(grep 'judge-boot\|^run-instance' "$SCRATCH/late.out" | head -n 5)"
splat late | head -n 1 | sed 's/^/hostile-instance:   /'
handed=$(grep -a -n '^WAY-KMSG-END ' "$log" | tail -n 1 | cut -d: -f1)
warned=$(grep -a -n 'WARNING: .*lkdtm' "$log" | head -n 1 | cut -d: -f1)
[ "${warned:-0}" -gt "${handed:-0}" ] || fail "the late warning is not after the hand-over on the console"
echo "hostile-instance: PASS (a hidden warning, with the forger inside or outside the control group, and a warning of the shutdown each fail the run; the quiet payload passes)"
