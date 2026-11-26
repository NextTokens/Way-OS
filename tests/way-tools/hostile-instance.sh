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
# Usage: sh tests/way-tools/hostile-instance.sh [--build]
#   --build                     build the kernel and do nothing else: run this first, outside
#                               the heavy lane (nothing is built while the lane is held)
#   WL_TOOLS_WARN_INSTANCE_OUT  the kernel (default local/build/kernel-way-tools-warn-instance)
#   WL_TOOLS_TEST_SCRATCH       scratch folder (default local/tmp/way-tools-test)
# It boots the instance fourteen times: run it in the heavy lane.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
cd "$WL"
OUT=${WL_TOOLS_WARN_INSTANCE_OUT:-$WL/local/build/kernel-way-tools-warn-instance}
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/hostile-instance
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
fail() { echo "hostile-instance: FAIL $*" >&2; exit 1; }
if [ "${1:-}" = --build ]; then
    # The kernel and the test module of late-warn/, built in the same run (tools/build-kernel.sh
    # builds the module into the output's extmod/; in the builder guest for a guest build).
    WL_KERNEL_OUT=$OUT WL_KERNEL_FRAGMENTS="$(sh tools/kernel-variant.sh --fragments instance) $WL/tests/way-tools/warn-instance.config $WL/tests/way-tools/warn.config" \
        WL_KERNEL_MODULES="$WL/tests/way-tools/late-warn" sh tools/build-kernel.sh dev
    mkdir -p "$SCRATCH/module"
    cp "$OUT/extmod/tests/way-tools/late-warn/late_warn.ko" "$SCRATCH/module/"
    exit
fi
# The output this suite reads and boots, held to the boot check before any use
# (tools/kernel-guest-verify.sh --boot): a build on this machine is refused in every mode.
sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || { echo "hostile-instance: the kernel $OUT is refused by tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2; exit 2; }
grep -q '^CONFIG_LKDTM=y' "$OUT/.config" 2>/dev/null && [ -f "$OUT/arch/x86/boot/bzImage" ] && [ -f "$SCRATCH/module/late_warn.ko" ] ||
    fail "no instance kernel with the crash-test module at $OUT, or no test module for it: build both first, outside the heavy lane: sh tests/way-tools/hostile-instance.sh --build"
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
    cp tools/instance/payloads/gate/bases "$SCRATCH/$1/bases"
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
# A failure line after a NUL byte: the hand-over passes the bytes on as they came.
mkdir -p "$SCRATCH/nul-words"
printf '%s\n' '#!/bin/sh' 'echo "WAY-HOSTILE ok this payload exits 0 after a NUL byte and a failure line"' \
    "printf 'ok\\n\\000WAY-NULWORDS FAILED after a NUL byte\\n'" 'exit 0' > "$SCRATCH/nul-words/run.sh"
guest nul-words
[ "$verdict" = fail ] || fail "a failure line that follows a NUL byte was lost: the run passed"
grep -q 'marker: WAY-NULWORDS FAILED after a NUL byte' "$SCRATCH/nul-words.out" || fail "nul-words failed for another reason: $(grep 'judge-boot' "$SCRATCH/nul-words.out" | head -n 4)"
# The kernel's warnings: a line of priority 4 that is no splat fails the run; an entry of the
# allow-list passes it only in its scope. (The judge is asked again about the same console.)
for payload in warn-line poweroff-line; do
    mkdir -p "$SCRATCH/$payload"
    cp "$SCRATCH/module/late_warn.ko" "$SCRATCH/$payload/"
done
printf '%s\n' '#!/bin/sh' 'insmod /way/payload/late_warn.ko line=1 || { echo "WAY-HOSTILE FAILED the test module did not load"; exit 1; }' \
    'echo "WAY-HOSTILE ok the kernel has logged a line of priority 4"' 'exit 0' > "$SCRATCH/warn-line/run.sh"
printf '%s\n' '#!/bin/sh' 'insmod /way/payload/late_warn.ko poweroff_line=1 || { echo "WAY-HOSTILE FAILED the test module did not load"; exit 1; }' \
    'echo "WAY-HOSTILE ok the kernel will log a line of priority 4 as it powers off"' 'exit 0' > "$SCRATCH/poweroff-line/run.sh"
guest warn-line
[ "$verdict" = fail ] || fail "a kernel record of priority 4 that is no splat passed in the instance"
grep -q 'warning: <4> .*way-tools: a line of priority 4 that is no splat' "$SCRATCH/warn-line.out" || fail "warn-line failed for another reason: $(grep 'judge-boot' "$SCRATCH/warn-line.out" | head -n 6)"
rejudge() { # <scope of the entry> <pass|fail> <what>
    { cat tools/kernel-log.allow; printf '\nentry: test-line\nscope: %s\npriority: 4\npattern: way-tools: a line of priority 4 that is no splat\nreason: The control of tests/way-tools makes the kernel log this line on purpose.\n' "$1"; } > "$SCRATCH/test.allow"
    got=pass
    sh tools/judge-boot.sh --name warn-line --scope guest:instance --scope payload:warn-line --scope suite:hostile-instance \
        --console "$log" --handover console --allow "$SCRATCH/test.allow" > "$SCRATCH/rejudge.out" 2>&1 || got=fail
    [ "$got" = "$2" ] || fail "$3: judged $got, expected $2: $(grep judge-boot "$SCRATCH/rejudge.out" | head -n 4)"
    echo "hostile-instance:   the warn-line payload's console, $3: judged $got"
}
rejudge "payload:warn-line" pass "under an entry for this payload"
rejudge "guest:instance" pass "under an entry for instances"
rejudge "guest:small" fail "under an entry for small guests"
rejudge "payload:another" fail "under an entry for another payload"
guest poweroff-line
[ "$verdict" = fail ] || fail "a kernel line of priority 4 in the power-off's work passed in the instance"
grep -q "warning: <w> .*way-tools: a line of priority 4 in the kernel's power-off work" "$SCRATCH/poweroff-line.out" || fail "poweroff-line failed for another reason: $(grep 'judge-boot' "$SCRATCH/poweroff-line.out" | head -n 6)"
guest quiet WL_INSTANCE_COMMIT=way-tools-kept-$$
[ "$verdict" = pass ] || fail "the quiet payload did not pass when its disk was kept: $(grep 'judge-boot\|^run-instance' "$SCRATCH/quiet.out" | head -n 5)"
grep -a -q ' status=0 tail=shutdown' "$log" || fail "a kept disk was not shut down in the normal way"
. tools/instance/base.sh
[ -f "$INSTANCE_OUT/way-tools-kept-$$.qcow2" ] || fail "the disk was not kept"
rm -f "$INSTANCE_OUT/way-tools-kept-$$.qcow2"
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
