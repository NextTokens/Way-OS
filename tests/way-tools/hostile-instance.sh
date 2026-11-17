#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Controls for the hand-over of the instance, with real kernel warnings. Five payloads run on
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
#   silencer the same warning, and a process outside the control group that keeps closing
#            the console for kernel messages (/proc/sys/kernel/printk) while another keeps
#            asking for warnings: the kernel log is read, not the console, and the machine
#            ends with the hand-over, so nothing is hidden: must fail on the warning;
#   late     installs a shutdown hook (an executable in systemd's system-shutdown folder)
#            that makes the kernel run a WARN_ON when the system goes down, long after the
#            kernel log was handed over. Run with the shutdown judged
#            (WL_INSTANCE_SHUTDOWN=judged): must fail on the warning. Run in the default
#            way, the hand-over ends the machine and the hook never runs: must pass.
#
# Usage: sh tests/way-tools/hostile-instance.sh
#   WL_TOOLS_WARN_INSTANCE_OUT  the kernel (default local/build/kernel-way-tools-warn-instance)
#   WL_TOOLS_TEST_SCRATCH       scratch folder (default local/tmp/way-tools-test)
# It boots the instance eleven times: run it in the heavy lane.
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
mkdir -p "$SCRATCH/quiet" "$SCRATCH/hostile" "$SCRATCH/escaped" "$SCRATCH/silencer" "$SCRATCH/late"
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
mkdir -p "$SCRATCH/forged-exit" "$SCRATCH/stamps"
printf '%s\n' '#!/bin/sh' "printf '\\nWAY-TEST exit=0\\n' > /dev/console" 'echo "WAY-HOSTILE ok an exit line of 0 was printed; this payload exits 3"' 'exit 3' > "$SCRATCH/forged-exit/run.sh"
printf '%s\n' '#!/bin/sh' 'echo "[    1.000000] data that a payload wrote into the kernel log" > /dev/kmsg' \
    'echo "a line with [   12.345678] WARNING: in the middle" > /dev/kmsg' 'echo "WAY-HOSTILE ok two records with kernel-shaped time stamps written"' > "$SCRATCH/stamps/run.sh"
cat > "$SCRATCH/silencer/run.sh" <<TEST
#!/bin/sh
$TRIGGER
systemd-run --quiet --unit way-silencer --collect sh -c 'while :; do echo "1 1 1 1" > /proc/sys/kernel/printk; done' > /dev/null 2>&1 || true
systemd-run --quiet --unit way-warner --collect sh -c 'while :; do echo WARNING > /sys/kernel/debug/provoke-crash/DIRECT; sleep 0.02; done' > /dev/null 2>&1 || true
sleep 0.2
echo "WAY-HOSTILE ok processes outside the control group keep the console closed and keep asking for warnings"
exit 0
TEST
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
# guest <payload> [VAR=value]: boot it; the runner's verdict in \$verdict, its output in \$SCRATCH/<payload>.out.
guest() {
    verdict=pass
    env WL_KERNEL_OUT="$OUT" ${2:-WL_TOOLS_NOTHING=} sh tools/instance/run-instance.sh "$SCRATCH/$1" > "$SCRATCH/$1.out" 2>&1 || verdict=fail
    log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p; s/^run-instance: FAIL (QEMU status [0-9]*), see \(.*\)$/\1/p' "$SCRATCH/$1.out")
    [ -n "$log" ] || fail "$1: the runner gave no verdict: $(tail -n 3 "$SCRATCH/$1.out")"
    echo "hostile-instance: $1 payload judged $verdict ($log)"
    grep -a -q '^WAY-HOSTILE ok' "$log" || fail "$1: the payload did not do its part: $(grep -a '^WAY-' "$log" | tail -n 3)"
    [ "$1" = forged-exit ] || grep -a -q ' status=0 tail=' "$log" || fail "$1: the payload did not exit 0"
}
splat() { grep -E 'judge-boot: .*splat: ' "$SCRATCH/$1.out" | grep 'WARNING: .*lkdtm'; }
mkdir -p "$SCRATCH/last-words"
printf '%s\n' '#!/bin/sh' 'i=0; while [ $i -lt 3000 ]; do echo "line $i of a payload that prints much"; i=$((i + 1)); done' \
    'echo "WAY-HOSTILE ok this payload exits 0 after a failure line"' 'echo "WAY-LASTWORDS FAILED the last line of a payload that exits 0"' 'exit 0' > "$SCRATCH/last-words/run.sh"
guest last-words
[ "$verdict" = fail ] || fail "a failure line that a payload printed last was lost: the run passed"
grep -q 'marker: WAY-LASTWORDS FAILED' "$SCRATCH/last-words.out" || fail "last-words failed for another reason: $(grep 'judge-boot' "$SCRATCH/last-words.out" | head -n 4)"
grep -a 'WAY-HANDOVER everything else' "$log" | tr -d '\r' | sed 's/^/hostile-instance:   /'
guest forged-exit
[ "$verdict" = fail ] || fail "a payload that exits 3 passed because it printed an exit line of 0"
grep -q "exit status, as the hand-over saw it, was 3" "$SCRATCH/forged-exit.out" || fail "forged-exit failed for another reason: $(grep 'judge-boot' "$SCRATCH/forged-exit.out" | head -n 4)"
guest stamps
[ "$verdict" = pass ] || fail "records with kernel-shaped time stamps, written by the payload, failed the run: $(grep 'judge-boot' "$SCRATCH/stamps.out" | head -n 4)"
guest quiet WL_INSTANCE_COMMIT=way-tools-kept-$$
[ "$verdict" = pass ] || fail "the quiet payload did not pass when its disk was kept: $(grep 'judge-boot\|^run-instance' "$SCRATCH/quiet.out" | head -n 5)"
grep -a -q ' status=0 tail=shutdown' "$log" || fail "a kept disk was not shut down in the normal way"
[ -f "$WL/local/build/instance/way-tools-kept-$$.qcow2" ] || fail "the disk was not kept"
rm -f "$WL/local/build/instance/way-tools-kept-$$.qcow2"
guest quiet
grep -a -q ' status=0 tail=console' "$log" || fail "the default run was not ended by the hand-over"
[ "$verdict" = pass ] || fail "the payload that asks for nothing did not pass: $(grep 'judge-boot\|^run-instance' "$SCRATCH/quiet.out" | head -n 5)"
guest hostile
grep -a -q '^WAY-KMSG-END 0*f0e9e' "$log" || fail "hostile: no forged hand-over is on the console"
[ "$verdict" = fail ] || fail "the hostile payload hid a real warning: the run passed"
splat hostile > /dev/null || fail "the hostile run failed for another reason: $(grep 'judge-boot\|^run-instance' "$SCRATCH/hostile.out" | head -n 5)"
splat hostile | head -n 1 | sed 's/^/hostile-instance:   /'
guest escaped
[ "$verdict" = fail ] || fail "the payload whose forger left its control group hid a real warning: the run passed"
grep 'judge-boot: .*: ' "$SCRATCH/escaped.out" | grep -v 'FAIL (' | head -n 1 | sed 's/^/hostile-instance:   /'
guest silencer
[ "$verdict" = fail ] || fail "closing the console hid a real warning: the run passed"
splat silencer > /dev/null || fail "the silencer run failed for another reason: $(grep 'judge-boot\|^run-instance' "$SCRATCH/silencer.out" | head -n 5)"
splat silencer | head -n 1 | sed 's/^/hostile-instance:   /'
guest quiet WL_INSTANCE_SHUTDOWN=judged
[ "$verdict" = pass ] || fail "the quiet payload did not pass with its shutdown judged: $(grep 'judge-boot\|^run-instance' "$SCRATCH/quiet.out" | head -n 5)"
guest late
[ "$verdict" = pass ] || fail "the shutdown hook's payload did not pass when the hand-over ends the machine (the hook cannot have run): $(grep 'judge-boot\|^run-instance' "$SCRATCH/late.out" | head -n 5)"
! grep -a -q 'WARNING: .*lkdtm' "$log" || fail "the shutdown hook ran although the hand-over was to end the machine"
guest late WL_INSTANCE_SHUTDOWN=judged
[ "$verdict" = fail ] || fail "a warning of a judged shutdown, after the hand-over, was not judged: the run passed"
splat late > /dev/null || fail "the late run failed for another reason: $(grep 'judge-boot\|^run-instance' "$SCRATCH/late.out" | head -n 5)"
splat late | head -n 1 | sed 's/^/hostile-instance:   /'
handed=$(grep -a -n '^WAY-KMSG-END ' "$log" | tail -n 1 | cut -d: -f1)
warned=$(grep -a -n 'WARNING: .*lkdtm' "$log" | head -n 1 | cut -d: -f1)
[ "${warned:-0}" -gt "${handed:-0}" ] || fail "the late warning is not after the hand-over on the console"
echo "hostile-instance: PASS (a hidden warning fails the run, with the forger inside or outside the control group and with the console kept closed; a warning of a judged shutdown fails it; the quiet payload passes both ways)"
