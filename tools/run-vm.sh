#!/bin/sh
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
# Exit status: 0 when the guest printed WAY-DONE and no failure marker.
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
    -append "console=ttyS0 panic=-1 ${WL_VM_APPEND:-}" \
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

status=0
"$@" < /dev/null 2>&1 | tee "$LOG" || status=$?
[ -z "$TPM_PID" ] || kill "$TPM_PID" 2>/dev/null || true

# A failure marker is a line that starts WAY-<SUITE> FAILED, whatever follows (a colon, a quote,
# more text: every form the suites print, as this judge has always taken it), or
# WAY-<SUITE>-FAILED as a whole word (the red-team batteries' form, printed also by child
# processes whose exit status nobody collects).
if grep -q "^WAY-DONE" "$LOG" && ! grep -q -E "^WAY-[A-Z0-9]+ FAILED|^WAY-[A-Z0-9]+-FAILED([^[:alnum:]_]|$)|Kernel panic|^WAY-TEST exit=[1-9]" "$LOG"; then
    echo "run-vm: PASS ($LOG)"
    exit 0
fi
echo "run-vm: FAIL, see $LOG" >&2
exit 1
