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
# Exit status: 0 when the guest printed WAY-DONE, no failure marker, and its
# whole kernel log without a splat (tools/judge-log.sh says what those are).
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
    -append "console=ttyS0 panic=-1 way.dmesg ${WL_VM_APPEND:-}" \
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

# The verdict. The guest's init keeps kernel messages off the console while a
# test runs (tools/guest/init), so a warning the test provoked is not among the
# lines above it: way.dmesg on the command line makes the init print the whole
# kernel log at the end, between WAY-DMESG-BEGIN and WAY-DMESG-END, and a run
# passes only when that print is there, joins the console and shows no splat.
# It joins the console when its first record is also among the lines above it:
# the console shows the kernel log from the boot's first record until the init
# takes over, so the two together are the whole log. A print that begins later
# than the console ended (the log's ring was overwritten: the debug variant
# fills it at boot) leaves records nobody saw. Markers and splats are
# tools/judge-log.sh's to name.
faults=0
fault() { echo "run-vm: $*" >&2; faults=$((faults + 1)); }
grep -q "^WAY-DONE" "$LOG" || fault "the guest did not print WAY-DONE"
judged=0
found=$(TMPDIR="$RUN" sh "$WL/tools/judge-log.sh" "$LOG") || judged=$?
if [ "$judged" -eq 1 ]; then
    printf '%s\n' "$found" | sed 's/^/run-vm:   /' >&2
    fault "a failure marker or a kernel splat in the log"
elif [ "$judged" -ne 0 ]; then
    fault "tools/judge-log.sh could not judge the log (status $judged)"
fi
first=$(tr -d '\r' < "$LOG" | sed -n '/^WAY-DMESG-BEGIN$/{n;p;q;}')
if ! grep -q "^WAY-DMESG-END" "$LOG"; then
    fault "the guest did not print its kernel log (no WAY-DMESG-END)"
elif [ -z "$first" ] || ! tr -d '\r' < "$LOG" | sed '/^WAY-DMESG-BEGIN$/,$d' | grep -q -a -F -x -e "$first"; then
    fault "the printed kernel log begins after the console's last kernel line: records between them were overwritten unseen"
fi
if [ "$faults" -eq 0 ]; then
    echo "run-vm: PASS ($LOG)"
    exit 0
fi
echo "run-vm: FAIL, see $LOG" >&2
exit 1
