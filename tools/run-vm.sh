#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boot the development guest once and print its serial console.
#
# The guest is an ordinary user process (QEMU with KVM), bounded in memory, CPU
# and time. The forked kernel never runs on the host itself.
# Usage: sh tools/run-vm.sh [name]
#   WL_VM_MEMORY    guest memory in MiB (default 2048)
#   WL_VM_CPUS      guest CPUs (default 4)
#   WL_VM_SECONDS   time limit for the whole run (default 180)
#   WL_VM_APPEND    extra kernel command line (for example way.shell)
#   WL_VM_TPM=1     attach a software TPM (state under local/tmp)
#   WL_VM_CPU_QUOTA host CPU time the whole guest may use, in percent of one
#                   CPU (default 100 per guest CPU). A guest that keeps every
#                   CPU busy can reach the default, and the host then pauses
#                   it for milliseconds at a time; a timing test asks for
#                   headroom so that it does not measure those pauses.
# Exit status: 0 when QEMU ended with status 0 after the guest powered itself
# off, the console holds no failure marker, and the guest's init handed over
# its whole kernel log without a splat (tools/judge-boot.sh says how that is
# proven, tools/judge-log.sh what markers and splats are).
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
NAME="${1:-dev}"
OUT="${WL_KERNEL_OUT:-$WL/local/build/kernel-$NAME}"
KERNEL="$OUT/arch/x86/boot/bzImage"
INITRD="$WL/local/build/initramfs-$NAME.cpio.gz"
MEMORY="${WL_VM_MEMORY:-2048}"
CPUS="${WL_VM_CPUS:-4}"
SECONDS_LIMIT="${WL_VM_SECONDS:-180}"
STAMP=$(date +%Y%m%d-%H%M%S)
RUN="$WL/local/tmp/vm-$NAME-$STAMP-$$"
LOG="$RUN/serial.log"

fail() { echo "run-vm: $*" >&2; exit 2; }
[ -f "$KERNEL" ] || fail "no kernel image at $KERNEL (run tools/build-kernel.sh)"
[ -f "$INITRD" ] || fail "no initramfs at $INITRD (run tools/mk-initramfs.sh)"
[ -w /dev/kvm ] || fail "/dev/kvm is not usable by this user"
mkdir -p "$RUN"

set -- qemu-system-x86_64 -name "waylinux-$NAME" -machine q35,accel=kvm -cpu host \
    -smp "$CPUS" -m "${MEMORY}M" -nodefaults -no-reboot \
    -kernel "$KERNEL" -initrd "$INITRD" \
    -append "console=ttyS0 panic=-1 log_buf_len=16M ${WL_VM_APPEND:-}" \
    -display none -monitor none -serial stdio \
    -device virtio-rng-pci

TPM_PID=""
if [ "${WL_VM_TPM:-0}" = 1 ]; then
    mkdir -p "$RUN/tpm"
    swtpm socket --tpm2 --tpmstate dir="$RUN/tpm" \
        --ctrl type=unixio,path="$RUN/tpm/sock" --flags not-need-init &
    TPM_PID=$!
    sleep 1
    set -- "$@" -chardev socket,id=chrtpm,path="$RUN/tpm/sock" \
        -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0
fi

if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope --quiet true 2>/dev/null; then
    set -- systemd-run --user --scope --quiet -p MemoryMax="$((MEMORY + 1024))M" \
        -p CPUQuota="${WL_VM_CPU_QUOTA:-$((CPUS * 100))}%" timeout --kill-after=10s "${SECONDS_LIMIT}s" "$@"
else
    set -- timeout --kill-after=10s "${SECONDS_LIMIT}s" "$@"
fi

# QEMU's own exit status, not that of the tee that shows and keeps its output.
{ status=0; "$@" < /dev/null 2>&1 || status=$?; echo "$status" > "$RUN/qemu.status"; } | tee "$LOG"
status=255
read -r status < "$RUN/qemu.status" || true
rm -f "$RUN/qemu.status"
[ -z "$TPM_PID" ] || kill "$TPM_PID" 2>/dev/null || true

# The verdict. The guest's init keeps kernel messages off the console while a
# test runs, so a warning the test provoked is not among the lines the test
# printed, and what a test prints proves nothing about the kernel. The init
# hands the kernel log over itself, at the end, in a form a test can neither
# forge nor cut short (tools/guest/init), and the ring is made large enough
# (log_buf_len above) that no test fills it by accident; one that does fails,
# because the log then no longer begins at the boot. A run passes only when
# QEMU ended with status 0 (a time limit or a QEMU failure is not a pass,
# whatever was printed before) and tools/judge-boot.sh finds: no failure
# marker; the test's exit status 0 in the hand-over's end line (not in what
# the test printed: a test that kills the script around it never completed);
# the kernel log whole and without a splat, the console's tail up to the
# kernel's power-off line included.
# A kernel record of priority 0 to 4 fails the run too, unless the allow-list
# (tools/kernel-log.allow) names it for what this boot is: a small guest, of
# this name, on a kernel built from these configuration fragments.
scopes="--scope guest:small --scope vm:$(printf %s "$NAME" | tr -c 'A-Za-z0-9._+-' '_')"
if [ -f "$OUT/.way-fragments" ]; then
    while IFS= read -r fragment; do
        scopes="$scopes --scope config:$(basename "$fragment" .config | tr -c 'A-Za-z0-9._+\n-' '_')"
    done < "$OUT/.way-fragments"
fi
faults=0
[ "$status" -eq 0 ] || { echo "run-vm: QEMU ended with status $status" >&2; faults=1; }
# shellcheck disable=SC2086  # the scopes are single words
TMPDIR="$RUN" sh "$WL/tools/judge-boot.sh" --name "$NAME" $scopes --console "$LOG" --printed > /dev/null || faults=1
if [ "$faults" -eq 0 ]; then
    echo "run-vm: PASS ($LOG)"
    exit 0
fi
echo "run-vm: FAIL, see $LOG" >&2
exit 1
