#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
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
#   WL_INSTANCE_DIST      the base, the distribution the instance is made from
#                         (tools/instance/base.sh; default debian). A file named
#                         "bases" in the payload lists the bases it is written for (one
#                         name a line); the prepared disk must be made from the
#                         chosen base's pinned image. Either mismatch fails the
#                         run before the instance starts. The run's report and
#                         its run folder (file "base") name the base, and
#                         the kernel-log judge is given the scope base:<name>.
#                         Every payload disk carries the base's package-source
#                         step (.way-apt-snapshot.sh, its record .way-archive,
#                         on Debian .way-apt-keyring.py); a payload disk of
#                         and .way-base
#                         (WL_INSTANCE_DIST, WL_INSTANCE_USER: the account
#                         cloud-init made)
#   WL_INSTANCE_BASE      prepared disk to start from, a name in the base's
#                         folder of prepared disks, local/build/instance-debian
#                         (default and "base": the base disk the environment file
#                         names, tools/instance/base.sh INSTANCE_BASE_DISK)
#   WL_INSTANCE_COMMIT    keep the disk of a passing run as a prepared disk of
#                         this name (how a layer with more packages is made)
#   WL_INSTANCE_TARGET    attach an empty target drive (/dev/disk/by-id/virtio-way-target
#                         in the guest, WL_INSTANCE_TARGET_SIZE, default 12G) and keep it
#                         after a passing run as <name>.target.qcow2 in the base's folder of
#                         prepared disks; a failing run deletes it. Not with
#                         WL_INSTANCE_COMMIT (docs/interfaces/way-instance.md, "A target drive")
#   WL_INSTANCE_RESULTS_SIZE  size of the results disk (default 64M)
#   WL_INSTANCE_SCRATCH_SIZE  also give the instance an empty ext4 scratch disk of this size,
#                         labelled way-scratch, without a journal (a sparse file, thrown
#                         away with the run, never read back)
#   WL_VM_SECONDS         time limit for the whole run (default 300); run.sh
#                         itself is stopped 60 seconds earlier, so that a
#                         payload that hangs still reports and powers off
#   WL_INSTANCE_VERBOSE=1 show the whole serial console, not only WAY- lines
#   WL_INSTANCE_SCOPE       words more for what this boot is, for the allow-list
#                           of kernel warnings (tools/kernel-log.allow)
#   WL_INSTANCE_SHUTDOWN=judged  let the instance shut down in the normal way
#                         after the payload and judge the kernel's messages
#                         of that shutdown too. Not for a payload that may be
#                         hostile: by default everything else in the
#                         instance is stopped before its kernel log is handed
#                         over and it is powered off right after, so that
#                         nothing a payload left running can act or print. A
#                         disk that is kept (WL_INSTANCE_COMMIT) is always
#                         shut down in the normal way.
#   and what tools/instance/boot.sh reads
# Exit status: 0 only when run.sh ran and exited 0 (as the hand-over of the
# kernel log reports it), the console holds no failure marker, the kernel log
# came back whole, ended and without a splat (tools/judge-boot.sh says how
# that is proven, tools/judge-log.sh what markers and splats are), and the
# instance was powered off.
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name
HERE="$WL/tools/instance"
. "$HERE/base.sh"
OUT="$INSTANCE_OUT"
BASE="$OUT/$(instance_prepared "${WL_INSTANCE_BASE:-base}")"
SECONDS_LIMIT="${WL_VM_SECONDS:-300}"
ID="run-$(date +%Y%m%d-%H%M%S)-$$"
DISKS="$OUT/$ID"
RUN="$INSTANCE_SCRATCH/$ID"
LOG="$RUN/serial.log"

fail() { echo "run-instance: $*" >&2; exit 2; }
# What this run makes on the host is this user's alone, whatever the caller's umask: its disks
# folder and run folder (0700), the payload's copy and disk, its logs, QEMU's error output, the
# display's sockets (boot.sh). What goes INTO a guest keeps the modes it has to have, given
# explicitly: the payload is copied with its own modes, and the files written into it here get
# theirs (a guest's unprivileged services read them, and an image builder copies them into the
# image).
umask 077
PATH="$PATH:/usr/sbin:/sbin"
[ $# -eq 1 ] || fail "usage: run-instance.sh <payload directory>"
PAYLOAD=$(CDPATH= cd -- "$1" 2>/dev/null && pwd && echo .) || fail "payload directory $1 does not exist"
PAYLOAD=${PAYLOAD%?}; PAYLOAD=${PAYLOAD%?}
[ -f "$PAYLOAD/run.sh" ] || fail "$PAYLOAD has no run.sh"
[ -f "$BASE" ] || fail "no prepared disk at $BASE. tools/instance/prepare.sh makes the base disk; a layer over it is made by running the payload that installs it with WL_INSTANCE_COMMIT=<its name> (desktop: tools/instance/payloads/desktop/run.sh says how; way-prompt: docs/interfaces/way-prompt.md)"
base_name=$(basename -- "$BASE" && echo .)
base_name=${base_name%?}; base_name=${base_name%?}
[ -z "${WL_INSTANCE_COMMIT:-}" ] || [ "$(instance_prepared "$WL_INSTANCE_COMMIT")" != "$base_name" ] ||
    fail "a disk cannot be kept under the name of the disk it is made from"
case "${WL_INSTANCE_COMMIT:-}" in base|"$INSTANCE_BASE_DISK") fail "a run never keeps its disk as the base disk (tools/instance/prepare.sh makes it)" ;; esac
# A target drive: guest bytes the run keeps only when it passes, under a name no disk has yet.
TARGET=${WL_INSTANCE_TARGET:-}
if [ -n "$TARGET" ]; then
    [ -z "${WL_INSTANCE_COMMIT:-}" ] || fail "WL_INSTANCE_TARGET and WL_INSTANCE_COMMIT are not given together: a run keeps its target drive or its own disk, not both"
    case "$TARGET" in .*|*[!A-Za-z0-9._-]*) fail "the target drive's name $TARGET is not a plain name (letters, digits and ._-, not first a dot)" ;; esac
    { [ ! -e "$OUT/$TARGET.target.qcow2" ] && [ ! -L "$OUT/$TARGET.target.qcow2" ]; } ||
        fail "a target drive is kept under the name $TARGET already ($OUT/$TARGET.target.qcow2)"
    target_size=${WL_INSTANCE_TARGET_SIZE:-12G}
    case "$target_size:${target_size%[MG]}" in *[MG]:[1-9]|*[MG]:[1-9]*[0-9]) ;; *) false ;; esac &&
        case "${target_size%[MG]}" in *[!0-9]*) false ;; esac ||
        fail "WL_INSTANCE_TARGET_SIZE is a whole number of M or G, not $target_size"
elif [ -n "${WL_INSTANCE_TARGET_SIZE:-}" ]; then
    fail "WL_INSTANCE_TARGET_SIZE without WL_INSTANCE_TARGET: no target drive is attached"
fi
# A payload is not run on a base it was not written for, nor a disk under another base's
# root partition and scopes: both are refused here, before anything is built or booted.
[ -f "$PAYLOAD/bases" ] || fail "$PAYLOAD has no file bases"
grep -qx "$INSTANCE_DIST" "$PAYLOAD/bases" ||
    fail "$PAYLOAD is written for the bases $(tr '\n' ' ' < "$PAYLOAD/bases")and not for $INSTANCE_DIST (its file bases)"
instance_disk_base "$BASE" || fail "the prepared disk $BASE does not belong to the base $INSTANCE_DIST"
# Without WL_KERNEL_OUT, the instance variant of kernel/variants.conf, built when absent.
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
KERNEL_OUT=$WL_KERNEL_OUT
kout_name=$(basename -- "$KERNEL_OUT" && echo .)
kout_name=${kout_name%?}; kout_name=${kout_name%?}
MODULES="$WL/local/build/instance/modules-$kout_name.img"
# The pinned image's own kernel (tools/instance/debian/image-kernel.sh) has its modules on the
# instance's root disk: no modules disk (tools/instance/boot.sh gives it its initramfs instead).
if [ -e "$KERNEL_OUT/.way-image-kernel" ]; then
    :
elif [ ! -f "$MODULES" ] || [ "$KERNEL_OUT/arch/x86/boot/bzImage" -nt "$MODULES" ]; then
    sh "$HERE/mk-modules.sh"
fi

# A run with a target drive keeps guest bytes from this folder: it must be this run's own, made
# here (mkdir fails on any entry of that name, a link too), before anything is put in it and
# before the removal of it at the exit is armed.
if [ -n "$TARGET" ]; then
    { [ ! -e "$DISKS" ] && [ ! -L "$DISKS" ] && mkdir -m 700 "$DISKS" 2>/dev/null &&
      [ -d "$DISKS" ] && [ ! -L "$DISKS" ]; } || fail "the run folder $DISKS exists already: a run with a target drive makes its own"
fi
# This run's own folder of logs and sockets: made here first, new and private (mkdir fails on any
# entry of that name, a link too; its parents may exist).
mkdir -p "$INSTANCE_SCRATCH"
{ mkdir -m 700 "$RUN" 2>/dev/null && [ -d "$RUN" ] && [ ! -L "$RUN" ]; } || {
    [ -z "$TARGET" ] || rmdir "$DISKS"
    fail "the run folder $RUN exists already: a run makes its own"
}
[ -n "$TARGET" ] || mkdir -m 700 -p "$DISKS"
chmod 700 "$DISKS"
mkdir "$RUN/results"
if [ -n "${WL_PEAK_OVERLAY_MARKER:-}" ]; then
    printf '%s\n' "$DISKS" > "$WL_PEAK_OVERLAY_MARKER"
fi
trap 'exit 143' TERM
trap 'rm -rf "$DISKS"; if [ -n "${WL_PEAK_OVERLAY_MARKER:-}" ]; then rm -f "$WL_PEAK_OVERLAY_MARKER"; fi' EXIT

# The payload as a read-only ext4 image, its files owned by root. It is made
# from a copy in which run.sh is executable: a checkout that does not keep
# file modes must not turn a test into one that silently does not run.
# The payload with its own modes (not the caller's umask's): a staged 0644 file stays 0644 in the
# guest and in what a builder guest copies into an image.
cp -R --preserve=mode "$PAYLOAD" "$DISKS/payload"
# The kernel log is part of the verdict, and nothing the payload can change may
# take part in handing it over. So the payload disk, which the instance gets
# read-only, has a run.sh of this script's: the static program
# tools/guest/handover.c. It commits to a secret on the console, runs the
# payload's own run.sh (as .way-run.sh) in a control group of its own and kills
# that group when the payload has returned. Then it stops everything else in
# the instance (it freezes every other control group, the system manager's
# too, and stops every process it can signal), prints the kernel log on the
# console up to an end line that opens the commitment and carries the
# payload's exit status, with the console open for the kernel's messages, and
# powers the instance off itself. The judge then has sequence numbers (nothing
# missing from the boot's first record on), an end and a status only that
# process can have printed, each record's facility (the kernel's own records,
# not what a program wrote into /dev/kmsg), and the kernel's messages from the
# hand-over to the power-off on a console nothing else could write to.
#
# The other way to end, for payloads that are not hostile: nothing is stopped,
# the hand-over returns, the instance shuts down as it always did, and the
# kernel's messages of that shutdown are judged on the console, whose other
# writers are trusted. A disk that is to be kept needs it (its file systems
# are unmounted).
SHUTDOWN=${WL_INSTANCE_SHUTDOWN:-}
[ -z "${WL_INSTANCE_COMMIT:-}" ] || SHUTDOWN=judged
[ -z "$TARGET" ] || SHUTDOWN=judged
case "$SHUTDOWN" in
"") HANDOVER=console; ENDS="" ;;
judged) HANDOVER=shutdown; ENDS=" way.shutdown=judged" ;;
*) fail "WL_INSTANCE_SHUTDOWN is judged or not set" ;;
esac
[ ! -e "$DISKS/payload/.way-run.sh" ] || fail "$PAYLOAD has a file named .way-run.sh"
mv "$DISKS/payload/run.sh" "$DISKS/payload/.way-run.sh"
for name in .way-base .way-archive .way-apt-snapshot.sh .way-apt-keyring.py; do
    [ ! -e "$DISKS/payload/$name" ] || fail "$PAYLOAD has a file named $name"
done
# Packages come from one dated snapshot of the base's archives (its environment file): every
# payload disk carries the base's step for it as .way-apt-snapshot.sh and the values it reads
# as .way-archive (tools/instance/base.sh: one contract, each base's own script). The record
# holds the named values and no others, each double-quoted whole (a value of several lines reads
# back as it was).
for name in $INSTANCE_ARCHIVE_VARIABLES; do
    eval "value=\${$name:-}"
    printf '%s="%s"\n' "$name" "$(printf '%s' "$value" | sed 's/[\\"$`]/\\&/g')"
done > "$DISKS/payload/.way-archive"
chmod 644 "$DISKS/payload/.way-archive"
install -m 644 "$INSTANCE_ARCHIVE_STEP" "$DISKS/payload/.way-apt-snapshot.sh"
[ -z "$INSTANCE_ARCHIVE_TOOL" ] || install -m 644 "$INSTANCE_ARCHIVE_TOOL" "$DISKS/payload/.way-apt-keyring.py"
# Name the base and its account for every payload.
printf 'WL_INSTANCE_DIST=%s\nWL_INSTANCE_USER=%s\n' "$INSTANCE_DIST" "$WL_INSTANCE_USER" > "$DISKS/payload/.way-base"
chmod 644 "$DISKS/payload/.way-base"
# The hand-over program's C compiler, chosen here by the rule of tools/toolroot-select.sh,
# not by PATH: the machine's cc under the default tool root, the selected tool root's GCC
# (tools/toolroot-bin/cc) under any other, or a failure; the file and its digest are printed
# for the run's record.
. "$WL/tools/toolroot-select.sh"
toolroot_select || fail "no tool root"
handover_cc_file=$(sh "$WL/tools/toolroot-bin/cc" --way-resolve && echo .) ||
    fail "no C compiler for the selected tool root (tools/toolroot-bin/cc)"
handover_cc_file=${handover_cc_file%?}; handover_cc_file=${handover_cc_file%?}
echo "run-instance: cc $handover_cc_file sha256 $(sha256sum < "$handover_cc_file" | cut -d' ' -f1)"
sh "$WL/tools/toolroot-bin/cc" -static -O2 -Wall -Wextra -Werror -o "$DISKS/payload/run.sh" "$WL/tools/guest/handover.c" ||
    fail "tools/guest/handover.c did not build as a static program"
chmod 755 "$DISKS/payload/run.sh" "$DISKS/payload/.way-run.sh"
# The payload as staged (the source's modes, the explicit ones above), never writable by others;
# its top folder, which the guest walks, 0755. A secret staged 0600 stays 0600.
chmod -R go-w "$DISKS/payload"
chmod 755 "$DISKS/payload"
size=$(( $(du -sm "$DISKS/payload" | cut -f1) * 5 / 4 + 8 ))
# Packed with the modes it was staged with (the source's, copied with them, and the explicit ones
# above), owned by root, whatever the umask: a 0644 file stays readable by the guest's
# unprivileged services, and a secret a caller stages 0600 (a signing key: image/secureboot/
# build-debian.sh, tools/release/guest-release-run.sh, tools/build-kernel-guest.sh) stays the
# guest root's alone. The modules image, which holds no secret, is normalised (mk-modules.sh).
# mkfs.ext4 is tools/toolroot-bin's (tools/toolroot-path.sh above): the tool root's e2fsprogs with
# the tree's pinned configuration (image/mke2fs.conf), never the machine's /etc/mke2fs.conf, which
# gives a disk this small 1 KiB blocks on Debian and 4 KiB on Ubuntu. It reads the archive on its
# standard input through libarchive, which it loads only when it runs: the tool root's, found by the
# root's own loader in the root or not at all (tools/toolroot-bin/mke2fs).
tar --owner=0 --group=0 --numeric-owner -cf - -C "$DISKS/payload" . |
    mkfs.ext4 -q -F -d - -L way-payload -O ^has_journal "$DISKS/payload.img" "${size}M"
# Its inode tables are zeroed here, not by the instance's kernel in the background while the
# payload runs (docs/interfaces/way-instance.md, "Nothing in flight at the power-off").
mkfs.ext4 -q -F -E lazy_itable_init=0 -L way-results "$DISKS/results.img" "${WL_INSTANCE_RESULTS_SIZE:-64M}"
qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$DISKS/disk.qcow2"
set --
if [ -n "${WL_INSTANCE_SCRATCH_SIZE:-}" ]; then
    # Its inode tables zeroed here, as the results disk's are.
    mkfs.ext4 -q -F -i 65536 -E lazy_itable_init=0 -O ^has_journal -L way-scratch "$DISKS/scratch.img" \
        "$WL_INSTANCE_SCRATCH_SIZE" || fail "WL_INSTANCE_SCRATCH_SIZE $WL_INSTANCE_SCRATCH_SIZE: no scratch disk of that size"
    # Written past this machine's page cache (cache=none): a build writes gigabytes there, and the
    # cache those writes would fill counts in the guest's memory scope (tools/instance/boot.sh).
    set -- -drive "file=$DISKS/scratch.img,if=virtio,format=raw,cache=none,aio=threads,discard=unmap"
fi
TARGET_DISK=""
if [ -n "$TARGET" ]; then
    TARGET_DISK=$DISKS/target.qcow2
    qemu-img create -q -f qcow2 "$TARGET_DISK" "${WL_INSTANCE_TARGET_SIZE:-12G}"
    target_id=$(stat -c %d:%i "$TARGET_DISK")
fi

inner=""
[ "$SECONDS_LIMIT" -gt 120 ] && inner="=$((SECONDS_LIMIT - 60))"
# The whole console goes to the log; the terminal gets the WAY- lines as they
# come, or everything with WL_INSTANCE_VERBOSE=1. When the payload prints
# "WAY-SCREENSHOT <name>", a picture of the display is taken from outside at
# that moment (the payload should leave the screen alone for a few seconds).
# Each line reaches the caller as the guest prints it: the shell reads the console itself and
# drops its carriage returns itself, with no program between (a filter such as GNU tr writes into
# a pipe in blocks of 4 KiB, and a caller that drives the guest by its lines, such as
# tests/way-desktop/drive.py, then sees a step's line only when more output follows). What it
# hands on, by design and by limit:
#   - every carriage return is removed (the serial console ends its lines with CR LF; the
#     caller reads lines): a CR is never handed on, wherever it stood in the line;
#   - a last line without its line end is handed on too, with one (the console's end);
#   - a NUL byte cannot be held by a shell variable and is dropped (the form before, tr and read,
#     dropped it too); the whole console, NULs included, is in the run's serial.log.
VERBOSE="${WL_INSTANCE_VERBOSE:-0}"
CR=$(printf '\r')
show() {
    while IFS= read -r line || [ -n "$line" ]; do
        while :; do
            case "$line" in
            *"$CR"*) line=${line%%"$CR"*}${line#*"$CR"} ;;
            *) break ;;
            esac
        done
        case "$line" in
        WAY-SCREENSHOT\ *)
            name=$(printf '%s' "${line#WAY-SCREENSHOT }" | tr -c 'A-Za-z0-9_-' '_')
            mkdir -p "$RUN/screenshots"
            sh "$HERE/screenshot.sh" "$RUN" "$RUN/screenshots/$name.png" || true ;;
        esac
        case "$VERBOSE$line" in 1*|0WAY-*) printf '%s\n' "$line" ;; esac
    done
}
# QEMU's error output: made here, this user's alone, before QEMU writes to it.
( umask 077; : > "$RUN/qemu.stderr" )
chmod 600 "$RUN/qemu.stderr"
started=$(date +%s)
{
    status=0
    WL_VM_SECONDS="$SECONDS_LIMIT" WL_VM_APPEND="way.payload$inner log_buf_len=16M$ENDS ${WL_VM_APPEND:-}" \
        WL_INSTANCE_TARGET_DISK="$TARGET_DISK" sh "$HERE/boot.sh" "$ID" "$DISKS/disk.qcow2" "$LOG" \
        -drive "file=$DISKS/payload.img,if=virtio,format=raw,readonly=on" \
        -drive "file=$DISKS/results.img,if=virtio,format=raw" "$@" 2>> "$RUN/qemu.stderr" || status=$?
    echo "$status" > "$RUN/qemu.status"
} | show
read -r status < "$RUN/qemu.status"
# QEMU's own error output stays in the run folder only when there is any.
[ -s "$RUN/qemu.stderr" ] || rm -f "$RUN/qemu.stderr"
# A QEMU that ended before it opened the console left no console file: an empty one, so that the
# readers below judge an empty console instead of stopping on a missing file.
[ -e "$LOG" ] || : > "$LOG"
elapsed=$(( $(date +%s) - started ))

# Read the results disk back without mounting it, with tools/readback.py alone:
# regular files and folders only, within bounds, and nothing at all if it
# refuses the disk (docs/interfaces/way-instance.md, "Reading results"). The
# largest results folder on record holds 39 entries and 1.38 GB, two folders
# deep; the byte bounds are the disk's size. Its journal is never replayed: a
# run that can pass ends through the hand-over, which freezes every file system
# (its journal written out), or through a normal shutdown; a disk whose journal
# was not finished (a run cut off, a guest that crashed) is read as it stands,
# and that fails the run (below). The reader runs with a core limit of exactly 1 byte, soft and
# hard (tools/boot-journal.sh says why): no core of it reaches the host's crash handler; when the
# limit cannot be set, the reader does not run and the run fails.
readback=0
summary=$(prlimit --core=1:1 python3 -I "$WL/tools/readback.py" --strict --into-empty --entries 10000 --depth 16 \
    "$DISKS/results.img" "$RUN/results" / . 2> "$DISKS/readback.err") || readback=$?
refusal=$(tail -n 1 "$DISKS/readback.err")
rmdir "$RUN/results/lost+found" 2>/dev/null || true

# The verdict. The instance keeps kernel messages off the console once the
# payload service runs, so a warning the payload provoked is not among the
# lines it printed, and what programs print proves nothing about the kernel:
# not the payload's status either. A run passes only when QEMU ended with
# status 0 and tools/judge-boot.sh finds no failure marker on the console and
# the hand-over there (above) in order: the payload's exit status 0 in its end
# line, the kernel log whole and without a splat, and the end the run was
# started for (powered off by the hand-over, or the judged shutdown).
tr -d '\r' < "$LOG" > "$RUN/serial.txt"
faults=0
fault() { echo "run-instance: $*" >&2; faults=$((faults + 1)); }
# The reader's line is its own words and numbers, never a name from the disk.
[ "$readback" -eq 0 ] ||
    fault "the results disk was not read back: ${refusal#readback: }"
case $summary in
*'the journal was not finished'*)
    fault "the results disk's journal was not finished: its results were read as they stand, without replay" ;;
esac
[ "$status" -eq 0 ] || fault "QEMU ended with status $status"
# QEMU's own error output (and boot.sh's), kept in the run folder; its last lines when QEMU ended
# with an error, above all when it ended before the console began.
if [ "$status" -ne 0 ] && [ -s "$RUN/qemu.stderr" ]; then
    [ -s "$LOG" ] || echo "run-instance: QEMU ended before the console began" >&2
    tail -n 15 "$RUN/qemu.stderr" | sed 's/^/run-instance: qemu: /' >&2
fi
# A kernel record of priority 0 to 4 fails the run too, unless the allow-list
# (tools/kernel-log.allow) names it for what this boot is: an instance, with
# this payload, built in this folder (the suites build theirs in a scratch
# folder of their own name: way-w1, way-auditquote), on a kernel built from
# these configuration fragments; and what WL_INSTANCE_SCOPE adds, a word or
# several.
word() { printf %s "$1" | tr -c 'A-Za-z0-9._+-' '_'; }
payload_base=$(basename -- "$PAYLOAD" && echo .)
payload_base=${payload_base%?}; payload_base=${payload_base%?}
payload_parent=$(dirname -- "$PAYLOAD" && echo .)
payload_parent=${payload_parent%?}; payload_parent=${payload_parent%?}
payload_suite=$(basename -- "$payload_parent" && echo .)
payload_suite=${payload_suite%?}; payload_suite=${payload_suite%?}
scopes="--scope guest:instance --scope base:$INSTANCE_DIST --scope payload:$(word "$payload_base") --scope suite:$(word "$payload_suite")"
for extra in ${WL_INSTANCE_SCOPE:-}; do
    scopes="$scopes --scope $(word "$extra")"
done
# The pinned Debian image's own kernel (tools/instance/debian/image-kernel.sh): its own scope.
[ ! -e "$KERNEL_OUT/.way-image-kernel" ] || scopes="$scopes --scope kernel:debian-image"
# instance_nested [<command line file>]: true when this machine is itself an instance of this
# project, that is when its kernel command line (/proc/cmdline; a host case names a file of its
# own) holds the payload's token as a word, "way.payload" or "way.payload=<value>", as every
# instance's does (WL_VM_APPEND below). A guest started here is then a guest inside a guest (the
# steps of tools/debvm/demonstrate.sh, run in its VM), judged with the scope nested:instance as
# well (tools/kernel-log.allow). The token alone decides; it says nothing about a builder guest
# (tools/builder-guest.sh decides that). Shell builtins only.
instance_nested() {
    read -r instance_nested_line 2>/dev/null < "${1:-/proc/cmdline}" || return 1
    case " $instance_nested_line " in
    *" way.payload "* | *" way.payload="*) return 0 ;;
    esac
    return 1
}
! instance_nested || scopes="$scopes --scope nested:instance"
if [ -f "$KERNEL_OUT/.way-fragments" ]; then
    while IFS= read -r fragment; do
        frag_name=$(basename -- "$fragment" .config && echo .)
        frag_name=${frag_name%?}; frag_name=${frag_name%?}
        scopes="$scopes --scope config:$(printf '%s' "$frag_name" | tr -c 'A-Za-z0-9._+-' '_')"
    done < "$KERNEL_OUT/.way-fragments"
fi
# shellcheck disable=SC2086  # the scopes are single words
TMPDIR="$RUN" sh "$WL/tools/judge-boot.sh" --name "$ID" $scopes --console "$RUN/serial.txt" --handover "$HANDOVER" > /dev/null ||
    fault "the logs did not pass tools/judge-boot.sh"
# A base whose indexes are pinned (tools/instance/base.sh: INSTANCE_ARCHIVE_CHECK) has its runs
# checked here as well, from what the run brought back (the guest's own comparison is not taken
# for the result): every run that had the network (it must have used the pinned step: the
# network of such an instance is for the package archives alone), and every run that shows the
# step or the mark of an unpinned snapshot (on the console, in the kernel log's dump, or as
# results/.way-archive-unpinned), with or without the network.
if [ -n "$INSTANCE_ARCHIVE_CHECK" ] &&
    { [ "${WL_INSTANCE_NET:-0}" = 1 ] || [ -e "$RUN/results/archive-indexes.txt" ] || [ -L "$RUN/results/archive-indexes.txt" ] ||
      [ -e "$RUN/results/.way-archive-unpinned" ] || [ -L "$RUN/results/.way-archive-unpinned" ] ||
      grep -a -q -e '^WAY-ARCHIVE ' -e 'WAY-ARCHIVE unpinned' "$RUN/serial.txt"; }; then
    archive_check_name=$(basename -- "$INSTANCE_ARCHIVE_CHECK" && echo .)
    archive_check_name=${archive_check_name%?}; archive_check_name=${archive_check_name%?}
    sh "$INSTANCE_ARCHIVE_CHECK" "$RUN" "$INSTANCE_ARCHIVE_PINS" >&2 ||
        fault "the package indexes of this run are not the pinned ones ($archive_check_name)"
fi
verdict=FAIL
[ "$faults" -ne 0 ] || verdict=PASS
printf '%s %s %s %s\n' "$INSTANCE_DIST" "$WL_INSTANCE_RELEASE" "$WL_INSTANCE_SERIAL" "$WL_INSTANCE_IMAGE" > "$RUN/base"
echo "run-instance: base $INSTANCE_DIST ($WL_INSTANCE_RELEASE, $WL_INSTANCE_IMAGE)"

if [ "$verdict" = PASS ] && [ -n "${WL_INSTANCE_COMMIT:-}" ]; then
    # The new disk names its backing disk relative to itself, like base.qcow2.
    (cd "$OUT" && qemu-img rebase -q -u -F qcow2 -b "$base_name" "$ID/disk.qcow2")
    mv "$DISKS/disk.qcow2" "$OUT/$WL_INSTANCE_COMMIT.qcow2"
    echo "run-instance: kept the disk as $OUT/$WL_INSTANCE_COMMIT.qcow2"
fi
if [ "$verdict" = PASS ] && [ -n "$TARGET" ]; then
    # The drive gets its name by a hard link (link(2): never over an entry of that name, a file, a
    # folder or a link, and never into a folder), and the name must then be this run's own file.
    # A process with this user's own rights that changes the output folder between this check and
    # the end of the run is outside what the runner holds against: it guards against a guest and
    # against names taken by mistake, not against the user who runs it.
    kept=$OUT/$TARGET.target.qcow2
    if ln -T "$TARGET_DISK" "$kept" 2>/dev/null && [ -f "$kept" ] && [ ! -L "$kept" ] &&
        [ "$(stat -c %d:%i "$kept")" = "$target_id" ]; then
        rm -f "$TARGET_DISK"
        echo "run-instance: kept the target drive as $kept"
    else
        echo "run-instance: the target drive could not be kept: $kept is not this run's drive (something took the name during the run)" >&2
        verdict=FAIL
    fi
fi
[ "$verdict" = PASS ] || [ -z "$TARGET" ] || echo "run-instance: the target drive of a run that did not pass is deleted" >&2

if [ "$verdict" = PASS ]; then
    echo "run-instance: PASS in ${elapsed}s ($LOG, results in $RUN/results)"
    exit 0
fi
[ "$status" -eq 124 ] && echo "run-instance: the time limit of ${SECONDS_LIMIT}s ended the run" >&2
echo "run-instance: FAIL (QEMU status $status), see $LOG" >&2
exit 1
