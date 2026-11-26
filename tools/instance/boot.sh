#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boot one instance disk under QEMU/KVM with this project's kernel.
#
# The low-level step shared by prepare.sh and run-instance.sh: it starts the
# guest and returns QEMU's exit status, and judges nothing. The guest is an
# ordinary user process, bounded in memory, CPU and time. The kernel is given
# to QEMU directly, so the image's own kernel and boot loader are not used and
# not changed, and there is no initramfs: the root file system is found by the
# partition identifier pinned in the base's environment file (tools/instance/base.sh).
# The one exception is the pinned image's own kernel (tools/instance/debian/image-kernel.sh, an
# output holding .way-image-kernel), the bootstrap of the guest build chain: it is given its
# initramfs from that output (-initrd), and no modules disk, as its modules are the image's own.
#
# Usage: sh tools/instance/boot.sh <name> <disk.qcow2> <serial.log> [qemu arguments...]
#   WL_INSTANCE_DIST     the base the disk was made from (tools/instance/base.sh)
#   WL_KERNEL_OUT        kernel output (default: the instance variant's for the builder,
#                        local/build/kernel-instance-guest, tools/kernel-builder.sh); it boots only
#                        what tools/kernel-guest-verify.sh --boot accepts
#   WL_VM_MEMORY         guest memory in MiB (default 2048)
#   WL_VM_MEMORY_HEADROOM  MiB the guest's memory scope allows above that, for QEMU itself and
#                        the page cache of its disks on this machine (default 1024)
#   WL_VM_CPUS           guest CPUs (default 4)
#   WL_VM_INVTSC=1       give the guest the invariant TSC (-cpu host,+invtsc): its kernel then
#                        keeps the TSC as its clock, so the guests it runs itself (an instance VM
#                        whose steps boot guests: tools/debvm/demonstrate.sh) get a stable clock
#   WL_VM_SECONDS        time limit for the whole run (default 600)
#   WL_VM_APPEND         extra kernel command line
#   WL_INSTANCE_NET=1    give the guest a network card on QEMU's user-mode
#                        network (outbound only, no host configuration)
#   WL_INSTANCE_DISPLAY=1  give the guest a display, a keyboard and a pointer.
#                        Nothing is shown on this machine: the display is
#                        reached through two sockets next to the serial log,
#                        vnc.sock for a viewer and qmp.sock for screenshots
#                        and input events
#   WL_INSTANCE_UNMASK=1 let the units listed in MASKED below start
#   WL_INSTANCE_NO_SCHEDULER=1 also mask the timers' target, cron, anacron, atd and sysstat (image builders)
#   WL_INSTANCE_CONSOLE=1  serial console on this terminal (Ctrl-a x ends it)
#   WL_INSTANCE_DISK_BOOT=1 boot the disk's installed bootloader/kernel; no
#                        external kernel, modules disk or command line
# Exit status: QEMU's own, or 124 when the time limit ended the run.
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/instance/base.sh"
[ $# -ge 3 ] || { echo "usage: boot.sh <name> <disk.qcow2> <serial.log> [qemu arguments...]" >&2; exit 2; }
NAME="$1"; DISK="$2"; LOG="$3"
shift 3
fail() { echo "boot: $*" >&2; exit 2; }
# A display instance starts QEMU from inside its run folder (below), so a caller's extra QEMU
# arguments are closed there: only the options the tracked callers pass (the runner's drives,
# the Secure Boot boot's firmware, TPM and machine settings: -drive, -chardev, -tpmdev, -device,
# -machine, -global), each with its one value; any other option is refused by its name.
if [ "${WL_INSTANCE_DISPLAY:-0}" = 1 ]; then
    # Each value is closed by its keys: for each allowed option, the keys the tracked callers use,
    # each with the type of its value; any other key, a bare word other than the option's own
    # backend or driver, a value not of its key's type, QEMU's JSON form and an escaped comma (,,)
    # are refused. -global only as the exact driver=,property=,value= triple a caller uses (not
    # its driver.property=value shorthand).
    #   -drive    file=<absolute path> if=virtio|pflash format=raw readonly=on unit=<number>
    #             cache=none|writeback aio=threads discard=unmap
    #             (tools/instance/run-instance.sh: payload, results, scratch drives;
    #             image/secureboot/boot.sh, tests/way-auditquote/secureboot-replay.py,
    #             tests/way-release/permissive.py: the firmware code and variables, a state drive)
    #   -machine  smm=on                                       (the Secure Boot callers)
    #   -global   driver=cfi.pflash01,property=secure,value=on (the Secure Boot callers)
    #   -chardev  socket  id=<id> path=<absolute path>         (the Secure Boot callers: the TPM)
    #   -tpmdev   emulator  id=<id> chardev=<id>               (the Secure Boot callers)
    #   -device   tpm-tis  tpmdev=<id>                         (the Secure Boot callers)
    # <id> is [A-Za-z0-9_.-]+, a number [0-9]+, an absolute path begins with / and has no ..
    # component.
    typed() {
        case "$1" in
        path) case "$2" in /*) case "$2/" in */../*) return 1 ;; esac ;; *) return 1 ;; esac ;;
        id) case "$2" in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac ;;
        number) case "$2" in ''|*[!0-9]*) return 1 ;; esac ;;
        *) case "$2" in ''|*'|'*) return 1 ;; esac
           case "|$1|" in *"|$2|"*) ;; *) return 1 ;; esac ;;
        esac
    }
    type_of() {
        case "$1 $2" in
        '-drive file'|'-chardev path') echo path ;;
        '-drive if') echo 'virtio|pflash' ;;
        '-drive format') echo raw ;;
        '-drive readonly'|'-machine smm') echo on ;;
        '-drive unit') echo number ;;
        '-drive cache') echo 'none|writeback' ;;
        '-drive aio') echo threads ;;
        '-drive discard') echo unmap ;;
        '-chardev id'|'-tpmdev id'|'-tpmdev chardev'|'-device tpmdev') echo id ;;
        *) return 1 ;;
        esac
    }
    expect=option option=
    for argument in "$@"; do
        if [ "$expect" = option ]; then
            case "$argument" in
            -drive|-chardev|-tpmdev|-device|-machine|-global) expect=value option=$argument ;;
            *) fail "a display instance takes no QEMU option $argument from its caller (only -drive, -chardev, -tpmdev, -device, -machine, -global)" ;;
            esac
            continue
        fi
        expect=option
        case "$argument" in
        '{'*) fail "a display instance takes no QEMU option in its JSON form from its caller ($option $argument)" ;;
        *,,*) fail "a display instance takes no escaped comma in a QEMU option from its caller ($option $argument)" ;;
        esac
        if [ "$option" = -global ]; then
            [ "$argument" = driver=cfi.pflash01,property=secure,value=on ] ||
                fail "a display instance takes -global only as a tracked caller gives it (driver=cfi.pflash01,property=secure,value=on), not $argument"
            continue
        fi
        rest=$argument first=1
        while [ -n "$rest" ]; do
            part=${rest%%,*}
            case "$part" in
            *=*)
                key=${part%%=*} value=${part#*=}
                kind=$(type_of "$option" "$key") ||
                    fail "a display instance takes no key $key in $option from its caller"
                typed "$kind" "$value" ||
                    fail "a display instance takes $option $key= only as $kind, not $value"
                ;;
            *)
                case "$first $option $part" in
                '1 -chardev socket'|'1 -tpmdev emulator'|'1 -device tpm-tis') ;;
                *) fail "a display instance takes no $option $part from its caller (its backend or driver is socket, emulator or tpm-tis, first)" ;;
                esac
                ;;
            esac
            first=0
            case "$rest" in *,*) rest=${rest#*,} ;; *) rest= ;; esac
        done
    done
    [ "$expect" = option ] || fail "a QEMU option without its value at the end of the caller's arguments"
fi
# What this boot makes (the display's sockets) is this user's alone, whatever the caller's umask.
umask 077
# A display instance starts QEMU from inside its run folder (below): every path QEMU is given is
# absolute first, so that none changes meaning there.
absolute() { case "$1" in /*) printf '%s\n' "$1" ;; *) printf '%s/%s\n' "$PWD" "$1" ;; esac; }
DISK=$(absolute "$DISK") LOG=$(absolute "$LOG")
. "$WL/tools/kernel-builder.sh"
OUT=${WL_KERNEL_OUT:-$(kernel_default_out instance)} || exit 2
OUT=$(absolute "$OUT")
KERNEL="$OUT/arch/x86/boot/bzImage"
out_base=$(basename -- "$OUT" && echo .)
out_base=${out_base%?}; out_base=${out_base%?}
MODULES="$WL/local/build/instance/modules-$out_base.img"
INITRD=
if [ -e "$OUT/.way-image-kernel" ]; then
    INITRD="$OUT/initrd.img"
    MODULES=
fi
MEMORY="${WL_VM_MEMORY:-2048}"
HEADROOM="${WL_VM_MEMORY_HEADROOM:-1024}"
case "$HEADROOM" in ''|*[!0-9]*) echo "boot: WL_VM_MEMORY_HEADROOM $HEADROOM is not a number of MiB" >&2; exit 2 ;; esac
CPUS="${WL_VM_CPUS:-4}"
SECONDS_LIMIT="${WL_VM_SECONDS:-600}"

# kernel_tmpdir: a suite's TMPDIR that does not exist yet (a clean checkout's local/tmp/<suite>) is
# made before the shared check (tools/kernel-guest-verify.sh) makes its scratch in it, when the
# path, resolved physically from its nearest existing folder, lies inside the checkout's
# local/tmp; any other TMPDIR is left as it is (and the check fails as before).
kernel_tmpdir() {
    _kt_dir=${TMPDIR:-}
    case "$_kt_dir" in /*) ;; *) return 0 ;; esac
    case "/$_kt_dir/" in */../*|*/./*) return 0 ;; esac
    [ ! -e "$_kt_dir" ] && [ ! -L "$_kt_dir" ] || return 0
    _kt_wl=$(CDPATH= cd -P -- "${WL:?}" 2> /dev/null && pwd -P && echo .) || return 0
    _kt_wl=${_kt_wl%?}; _kt_wl=${_kt_wl%?}
    _kt_base=$_kt_wl/local/tmp
    # The checkout's own local/tmp only: one that is a link, or resolves anywhere but there, is not.
    [ ! -L "$WL/local/tmp" ] || return 0
    if [ -d "$WL/local/tmp" ]; then
        _kt_base=$(CDPATH= cd -P -- "$WL/local/tmp" && pwd -P && echo .) || return 0
        _kt_base=${_kt_base%?}; _kt_base=${_kt_base%?}
    fi
    [ "$_kt_base" = "$_kt_wl/local/tmp" ] || return 0
    _kt_up=${_kt_dir%/} _kt_rest=
    while [ ! -e "$_kt_up" ] && [ ! -L "$_kt_up" ]; do
        _kt_rest=/${_kt_up##*/}$_kt_rest
        _kt_up=${_kt_up%/*}
        [ -n "$_kt_up" ] || return 0
    done
    _kt_real=$(CDPATH= cd -P -- "$_kt_up" 2> /dev/null && pwd -P && echo .) || return 0
    _kt_real=${_kt_real%?}; _kt_real=${_kt_real%?}
    _kt_real=$_kt_real$_kt_rest
    case "$_kt_real" in "$_kt_base"/?*) mkdir -p -- "$_kt_real" 2> /dev/null || : ;; esac
}
if [ "${WL_INSTANCE_DISK_BOOT:-0}" != 1 ]; then
    [ -f "$KERNEL" ] || fail "no kernel image at $KERNEL (see docs/interfaces/way-instance.md)"
    kernel_tmpdir
    # Booted only as the boot check accepts it: the pinned image's own kernel, or a guest build
    # whose whole chain passes the allowlist; a kernel built here is refused in every mode.
    sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || fail "the kernel output $OUT is not booted: it does not pass tools/kernel-guest-verify.sh --boot"
fi
[ -f "$DISK" ] || fail "no instance disk at $DISK"
[ -w /dev/kvm ] || fail "/dev/kvm is not usable by this user"

# Units of the distribution a test instance is better without, kept from
# starting by systemd's own kernel command line switch; the disk is unchanged.
# snapd adds half a second to a boot and three seconds to every shutdown, and
# calls its store when there is a network. The timers start package work in
# the background, which would hold the package lock against a payload that
# installs something, or fetch news nobody reads.
MASKED="snapd.service snapd.socket snapd.seeded.service
    apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service
    motd-news.timer update-notifier-download.timer fwupd-refresh.timer
    ${WL_INSTANCE_MASKED:-}"
# An image builder's guest (image/build.sh and the other image builders set
# WL_INSTANCE_NO_SCHEDULER=1): no timer, cron, anacron or at job starts, so no daily job writes
# into the root being built (image/guest/scheduler.sh keeps it so and shows it). sysstat.service
# starts its own three timers, not through timers.target.
if [ "${WL_INSTANCE_NO_SCHEDULER:-0}" = 1 ]; then
    MASKED="$MASKED timers.target cron.service anacron.service atd.service sysstat.service"
fi
# No audit daemon runs in the guest, so the kernel log is the only place Linux-audit records
# go, copied under printk's rate limiter (by default ten in five seconds). A boot makes about
# 185 of them within a second; the limiter stays on, with room for 400 a second
# (docs/interfaces/way-instance.md, the same as the installed images' command line).
APPEND="root=PARTUUID=$WL_INSTANCE_ROOT_PARTUUID ro console=ttyS0 panic=-1 security=apparmor sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400"
# The pinned image's own kernel keeps the kernel's default audit backlog of 64 records, which the
# boot's burst of AppArmor profile loads can overrun while the records are copied to the console
# (no audit daemon runs): "audit: backlog limit exceeded", records lost. Its command line raises
# the backlog, so none is lost; the project's kernels' command line is unchanged.
[ -z "$INITRD" ] || APPEND="$APPEND audit_backlog_limit=8192"
if [ "${WL_INSTANCE_UNMASK:-0}" != 1 ]; then
    for unit in $MASKED; do
        APPEND="$APPEND systemd.mask=$unit"
    done
fi

# The instance disk is first; other disks are found by label, not by order.
CACHE=unsafe
# Installed images and their persistent audit journals need guest flushes honored.
[ "${WL_INSTANCE_DISK_BOOT:-0}" != 1 ] || CACHE=writeback
set -- -drive "file=$DISK,if=virtio,format=qcow2,cache=$CACHE,discard=unmap" "$@"
if [ "${WL_INSTANCE_DISK_BOOT:-0}" != 1 ] && [ -n "$MODULES" ] && [ -f "$MODULES" ]; then
    set -- "$@" -drive "file=$MODULES,if=virtio,format=raw,readonly=on"
    APPEND="$APPEND way.modules"
fi
# A target drive (tools/instance/run-instance.sh, WL_INSTANCE_TARGET): found in the guest by its
# serial, /dev/disk/by-id/virtio-way-target; it is kept, so the guest's flushes are honoured. Its
# PCI slot is fixed after every slot QEMU gives the other devices (at most ten here), so it is
# probed last and the instance disk stays the guest's first disk (/dev/vda), which the builders'
# guards name: without a slot of its own it is created first and takes that name.
if [ -n "${WL_INSTANCE_TARGET_DISK:-}" ]; then
    [ -f "$WL_INSTANCE_TARGET_DISK" ] || fail "no target drive at $WL_INSTANCE_TARGET_DISK"
    WL_INSTANCE_TARGET_DISK=$(absolute "$WL_INSTANCE_TARGET_DISK")
    set -- "$@" -drive "file=$WL_INSTANCE_TARGET_DISK,if=none,id=way-target,format=qcow2,cache=writeback,discard=unmap" \
        -device virtio-blk-pci,drive=way-target,serial=way-target,bus=pcie.0,addr=0x18
fi
if [ "${WL_INSTANCE_NET:-0}" = 1 ]; then
    set -- "$@" -nic user,model=virtio-net-pci
fi
if [ "${WL_INSTANCE_DISPLAY:-0}" = 1 ]; then
    SOCKETS=$(dirname -- "$LOG" && echo .)
    SOCKETS=${SOCKETS%?}; SOCKETS=${SOCKETS%?}
    # The display's two sockets are made in the run folder under the RELATIVE addresses vnc.sock
    # and qmp.sock, QEMU started from inside that folder: a Unix socket's address holds at most
    # 107 bytes, and the folder's own path depends on the checkout's depth. The clients connect
    # from inside it the same way (tests/way-desktop/drive.py QMP, tools/instance/screenshot.sh).
    # The folder must be this user's own and private (whoever can open qmp.sock drives the
    # instance): a folder, not a link, owned by this user, mode 0700.
    [ -d "$SOCKETS" ] && [ ! -L "$SOCKETS" ] && [ "$(stat -c '%u %a' "$SOCKETS")" = "$(id -u) 700" ] ||
        fail "the display's socket folder $SOCKETS is not a private folder of this user (a folder, not a link, mode 0700)"
    set -- "$@" -device virtio-vga -device virtio-keyboard-pci -device virtio-tablet-pci \
        -vnc unix:vnc.sock -qmp unix:qmp.sock,server=on,wait=off
fi

LIMIT="timeout --kill-after=10s ${SECONDS_LIMIT}s"
if [ "${WL_INSTANCE_CONSOLE:-0}" = 1 ]; then
    LIMIT="timeout --foreground --kill-after=10s ${SECONDS_LIMIT}s"
    set -- -chardev "stdio,id=console,mux=on,signal=off,logfile=$LOG" \
        -serial chardev:console -mon chardev=console "$@"
else
    APPEND="$APPEND systemd.mask=serial-getty@ttyS0.service"
    set -- -chardev "stdio,id=console,signal=off,logfile=$LOG" \
        -serial chardev:console -monitor none "$@"
fi

if [ "${WL_INSTANCE_DISK_BOOT:-0}" != 1 ]; then
    set -- -kernel "$KERNEL" -append "$APPEND ${WL_VM_APPEND:-}" "$@"
    [ -z "$INITRD" ] || set -- -initrd "$INITRD" "$@"
fi
if [ "${WL_INSTANCE_DISPLAY:-0}" = 1 ]; then
    # Started from inside the run folder: no path QEMU is given may be relative, or it would be
    # read there: the values of file=, path=, logfile=, filename=, mem-path=, script=,
    # downscript= and romfile= (also as a driver's property, driver.romfile=, and as -global's
    # property=romfile,value=), the argument of -kernel, -initrd, -bios, -pflash, and -incoming's
    # file: form.
    # The ones made here are absolute already.
    previous=
    for argument in "$@"; do
        case "$previous" in -kernel|-initrd|-bios|-pflash)
            case "$argument" in /*) ;; *) fail "a relative path for $previous: $argument" ;; esac ;;
        -incoming)
            case "$argument" in file:/*) ;; file:*) fail "a relative path for -incoming: $argument" ;; esac ;;
        esac
        # Every key=value whose key names a host path (a driver's property as driver.key=value
        # too, and -global's property=<key>,value=<path>) must be absolute.
        rest=$argument property=
        while [ -n "$rest" ]; do
            part=${rest%%,*}
            key=${part%%=*}
            case "$part" in *=*) value=${part#*=} ;; *) value= ;; esac
            case "$key" in property) property=$value ;; esac
            name=${key##*.}
            [ "$key" != value ] || name=$property
            case "$name" in file|path|logfile|filename|mem-path|script|downscript|romfile)
                case "$part" in *=*)
                    case "$value" in /*) ;; *) fail "a relative path in a QEMU argument: $part" ;; esac ;;
                esac ;;
            esac
            case "$rest" in *,*) rest=${rest#*,} ;; *) rest= ;; esac
        done
        previous=$argument
    done
    cd "$SOCKETS" || fail "cannot enter the run folder $SOCKETS"
fi
cpu=host
case "${WL_VM_INVTSC:-0}" in
0) ;;
1) cpu=host,+invtsc ;;
*) fail "WL_VM_INVTSC is 0 or 1, not ${WL_VM_INVTSC}" ;;
esac
set -- qemu-system-x86_64 -name "waylinux-instance-$NAME" -machine q35,accel=kvm -cpu "$cpu" \
    -smp "$CPUS" -m "${MEMORY}M" -nodefaults -no-reboot -display none \
    -device virtio-rng-pci "$@"

# shellcheck disable=SC2086
if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope --quiet true 2>/dev/null; then
    set -- systemd-run --user --scope --quiet -p MemoryMax="$((MEMORY + HEADROOM))M" \
        -p CPUQuota="$((CPUS * 100))%" $LIMIT "$@"
else
    set -- $LIMIT "$@"
fi

if [ "${WL_INSTANCE_CONSOLE:-0}" = 1 ]; then
    exec "$@"
fi
exec "$@" < /dev/null
