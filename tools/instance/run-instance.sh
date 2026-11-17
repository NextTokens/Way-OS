#!/bin/sh
# Boot the instance once with a payload and judge the run from outside.
#
# The payload is a directory with a program named run.sh. It reaches the
# instance as a read-only disk, run.sh runs there as root once the boot has
# finished, and the instance powers itself off. The instance's disk is a
# throwaway overlay of a prepared disk, so every run starts from the same
# state and leaves nothing behind. What run.sh writes under $WAY_RESULTS comes
# back in the run's results directory, next to the serial log. With a display
# (WL_INSTANCE_DISPLAY=1), a line "WAY-SCREENSHOT <name>" from the payload has
# a picture of the screen taken from outside, into the run's screenshots
# directory.
#
# Usage: sh tools/instance/run-instance.sh <payload directory>
#   WL_INSTANCE_BASE      prepared disk to start from, a name under
#                         local/build/instance (default base)
#   WL_INSTANCE_COMMIT    keep the disk of a passing run as a prepared disk of
#                         this name (how a layer with more packages is made)
#   WL_INSTANCE_RESULTS_SIZE  size of the results disk (default 64M)
#   WL_VM_SECONDS         time limit for the whole run (default 300); run.sh
#                         itself is stopped 60 seconds earlier, so that a
#                         payload that hangs still reports and powers off
#   WL_INSTANCE_VERBOSE=1 show the whole serial console, not only WAY- lines
#   and what tools/instance/boot.sh reads
# Exit status: 0 only when run.sh ran and exited 0, the instance printed
# WAY-DONE and no failure marker, its kernel log came back whole, ended and
# without a splat (tools/judge-boot.sh says how that is proven,
# tools/judge-log.sh what markers and splats are), and it powered itself off.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$WL/tools/instance"
OUT="$WL/local/build/instance"
BASE="$OUT/${WL_INSTANCE_BASE:-base}.qcow2"
SECONDS_LIMIT="${WL_VM_SECONDS:-300}"
ID="run-$(date +%Y%m%d-%H%M%S)-$$"
DISKS="$OUT/$ID"
RUN="$WL/local/tmp/way-instance/$ID"
LOG="$RUN/serial.log"

fail() { echo "run-instance: $*" >&2; exit 2; }
PATH="$PATH:/usr/sbin:/sbin"
[ $# -eq 1 ] || fail "usage: run-instance.sh <payload directory>"
PAYLOAD=$(cd "$1" 2>/dev/null && pwd) || fail "payload directory $1 does not exist"
[ -f "$PAYLOAD/run.sh" ] || fail "$PAYLOAD has no run.sh"
[ -f "$BASE" ] || fail "no prepared disk at $BASE (run tools/instance/prepare.sh)"
[ "${WL_INSTANCE_COMMIT:-}" != "${WL_INSTANCE_BASE:-base}" ] || fail "a disk cannot be kept under the name of the disk it is made from"
# Without WL_KERNEL_OUT, the instance variant of kernel/variants.conf, built when absent.
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
KERNEL_OUT=$WL_KERNEL_OUT
MODULES="$OUT/modules-$(basename "$KERNEL_OUT").img"
if [ ! -f "$MODULES" ] || [ "$KERNEL_OUT/arch/x86/boot/bzImage" -nt "$MODULES" ]; then
    sh "$HERE/mk-modules.sh"
fi

mkdir -p "$DISKS" "$RUN/results"
if [ -n "${WL_PEAK_OVERLAY_MARKER:-}" ]; then
    printf '%s\n' "$DISKS" > "$WL_PEAK_OVERLAY_MARKER"
fi
trap 'exit 143' TERM
trap 'rm -rf "$DISKS"; if [ -n "${WL_PEAK_OVERLAY_MARKER:-}" ]; then rm -f "$WL_PEAK_OVERLAY_MARKER"; fi' EXIT

# The payload as a read-only ext4 image, its files owned by root. It is made
# from a copy in which run.sh is executable: a checkout that does not keep
# file modes must not turn a test into one that silently does not run.
cp -R "$PAYLOAD" "$DISKS/payload"
# The kernel log is part of the verdict, and the instance's own service saves
# it without checking that it is whole. So the payload disk gets a run.sh of
# this script's around the payload's (which runs as .way-run.sh): when the
# payload has returned, it writes one last record that names this run's token
# into the kernel log and saves the log, record by record as /dev/kmsg gives
# it, to the results disk. The judge then has sequence numbers (nothing
# missing from the boot's first record on), that last record (the capture was
# not cut short, by a full disk or anything else), and each record's facility
# (the kernel's own records, not what a program wrote into /dev/kmsg).
[ ! -e "$DISKS/payload/.way-run.sh" ] || fail "$PAYLOAD has a file named .way-run.sh"
TOKEN=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
mv "$DISKS/payload/run.sh" "$DISKS/payload/.way-run.sh"
cat > "$DISKS/payload/run.sh" <<WRAPPER
#!/bin/sh
# Written by tools/instance/run-instance.sh around the payload's run.sh.
status=0
./.way-run.sh || status=\$?
echo "WAY-KMSG-LAST $TOKEN" > /dev/kmsg
python3 -c '
import os, sys
log = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
with open(sys.argv[1], "wb") as out:
    while True:
        try:
            out.write(os.read(log, 65536))
        except BlockingIOError:  # the end of the log
            break
        except BrokenPipeError:  # records were overwritten under the reader; the gap will show
            continue
    out.flush()
    os.fsync(out.fileno())
' "\$WAY_RESULTS/kmsg.log"
echo "WAY-KMSG saved status=\$?"
exit \$status
WRAPPER
chmod 755 "$DISKS/payload/run.sh" "$DISKS/payload/.way-run.sh"
size=$(( $(du -sm "$DISKS/payload" | cut -f1) * 5 / 4 + 8 ))
tar --owner=0 --group=0 --numeric-owner -cf - -C "$DISKS/payload" . |
    mkfs.ext4 -q -F -d - -L way-payload -O ^has_journal "$DISKS/payload.img" "${size}M"
mkfs.ext4 -q -F -L way-results "$DISKS/results.img" "${WL_INSTANCE_RESULTS_SIZE:-64M}"
qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$DISKS/disk.qcow2"

inner=""
[ "$SECONDS_LIMIT" -gt 120 ] && inner="=$((SECONDS_LIMIT - 60))"
# The whole console goes to the log; the terminal gets the WAY- lines as they
# come, or everything with WL_INSTANCE_VERBOSE=1. When the payload prints
# "WAY-SCREENSHOT <name>", a picture of the display is taken from outside at
# that moment (the payload should leave the screen alone for a few seconds).
VERBOSE="${WL_INSTANCE_VERBOSE:-0}"
show() {
    tr -d '\r' | while IFS= read -r line; do
        case "$line" in
        WAY-SCREENSHOT\ *)
            name=$(printf '%s' "${line#WAY-SCREENSHOT }" | tr -c 'A-Za-z0-9_-' '_')
            mkdir -p "$RUN/screenshots"
            sh "$HERE/screenshot.sh" "$RUN" "$RUN/screenshots/$name.png" || true ;;
        esac
        case "$VERBOSE$line" in 1*|0WAY-*) printf '%s\n' "$line" ;; esac
    done
}
started=$(date +%s)
{
    status=0
    WL_VM_SECONDS="$SECONDS_LIMIT" WL_VM_APPEND="way.payload$inner log_buf_len=16M ${WL_VM_APPEND:-}" \
        sh "$HERE/boot.sh" "$ID" "$DISKS/disk.qcow2" "$LOG" \
        -drive "file=$DISKS/payload.img,if=virtio,format=raw,readonly=on" \
        -drive "file=$DISKS/results.img,if=virtio,format=raw" 2>&1 || status=$?
    echo "$status" > "$RUN/qemu.status"
} | show
read -r status < "$RUN/qemu.status"
elapsed=$(( $(date +%s) - started ))

# Read the results disk back without mounting it. A guest that was cut off
# leaves a journal to replay first.
e2fsck -p "$DISKS/results.img" >/dev/null 2>&1 || true
debugfs -R "rdump / $RUN/results" "$DISKS/results.img" >/dev/null 2>&1 || true
rmdir "$RUN/results/lost+found" 2>/dev/null || true

# The verdict. The instance keeps kernel messages off the console once the
# payload service runs, so a warning the payload provoked is not in the serial
# log, and what programs print there proves nothing about the kernel. A run
# passes only when tools/judge-boot.sh finds no failure marker on the console
# and the kernel log this run saved (above) whole, ended and without a splat.
tr -d '\r' < "$LOG" > "$RUN/serial.txt"
faults=0
fault() { echo "run-instance: $*" >&2; faults=$((faults + 1)); }
[ "$status" -eq 0 ] || fault "QEMU ended with status $status"
grep -q '^WAY-TEST exit=0$' "$RUN/serial.txt" || fault "the payload did not report exit status 0"
grep -q '^WAY-DONE' "$RUN/serial.txt" || fault "the instance did not print WAY-DONE"
TMPDIR="$RUN" sh "$WL/tools/judge-boot.sh" --name "$ID" --console "$RUN/serial.txt" \
    --kmsg "$RUN/results/kmsg.log" --end "$TOKEN" > /dev/null || fault "the logs did not pass tools/judge-boot.sh"
verdict=FAIL
[ "$faults" -ne 0 ] || verdict=PASS

if [ "$verdict" = PASS ] && [ -n "${WL_INSTANCE_COMMIT:-}" ]; then
    # The new disk names its backing disk relative to itself, like base.qcow2.
    (cd "$OUT" && qemu-img rebase -q -u -F qcow2 -b "$(basename "$BASE")" "$ID/disk.qcow2")
    mv "$DISKS/disk.qcow2" "$OUT/$WL_INSTANCE_COMMIT.qcow2"
    echo "run-instance: kept the disk as $OUT/$WL_INSTANCE_COMMIT.qcow2"
fi

if [ "$verdict" = PASS ]; then
    echo "run-instance: PASS in ${elapsed}s ($LOG, results in $RUN/results)"
    exit 0
fi
[ "$status" -eq 124 ] && echo "run-instance: the time limit of ${SECONDS_LIMIT}s ended the run" >&2
echo "run-instance: FAIL (QEMU status $status), see $LOG" >&2
exit 1
