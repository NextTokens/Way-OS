#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Supply private virtual firmware/TPM devices to the bounded instance runner.
# Not a direct entry point: the walk runners call it after secureboot_keys (keys.sh), which checks
# the scratch it reads (its keys, firmware and TPM emulator) and makes it again when it is not complete.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
case "${WL_INSTANCE_DIST:-debian}" in
debian) export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot-debian} ;;
*) echo "boot: WL_INSTANCE_DIST is debian, not $WL_INSTANCE_DIST: the earlier base's Secure Boot path has left the tree" >&2; exit 2 ;;
esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
[ $# -ge 3 ] || exit 2
name=$1 disk=$2 log=$3
shift 3
run=$(dirname "$log")
case "$(realpath "$run")/" in "$TMPDIR"/*/) ;; *) echo 'private unit run directory required' >&2; exit 2 ;; esac
[ ! -e "$run/tpm" ] && [ ! -e "$run/vars.fd" ] || { echo 'use a fresh VM run directory' >&2; exit 2; }
mkdir "$run/tpm"
# WL_SECUREBOOT_TPM_LOG_LEVEL=<n>: the software TPM logs its commands into tpm.log (20 shows
# each one). Suites that pin or enrol a boot set it: the log is their evidence when the
# firmware did not measure.
"$TMPDIR/tools/swtpm" socket --tpm2 --tpmstate "dir=$run/tpm" \
    --ctrl "type=unixio,path=$run/tpm.sock" --flags not-need-init \
    --seccomp action=none \
    ${WL_SECUREBOOT_TPM_LOG_LEVEL:+--log "level=$WL_SECUREBOOT_TPM_LOG_LEVEL,file=$run/tpm.log"} \
    >> "$run/tpm.log" 2>&1 &
tpm_pid=$!
trap 'kill "$tpm_pid" 2>/dev/null || :; wait "$tpm_pid" 2>/dev/null || :' EXIT HUP INT TERM
n=0
while [ ! -S "$run/tpm.sock" ]; do
    kill -0 "$tpm_pid" || { cat "$run/tpm.log"; exit 1; }
    n=$((n + 1)); [ "$n" -lt 100 ] || exit 1
    sleep .05
done
case "${WAY_SECUREBOOT_MODE:-secure}" in
secure) cp "$TMPDIR/firmware/enrolled.fd" "$run/vars.fd" ;;
uefi) cp "$TMPDIR/firmware/blank.fd" "$run/vars.fd" ;;
bios) ;;
*) echo 'mode must be secure, uefi or bios' >&2; exit 2 ;;
esac
if [ "${WAY_SECUREBOOT_MODE:-secure}" != bios ]; then
    set -- -machine smm=on -global driver=cfi.pflash01,property=secure,value=on \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$TMPDIR/firmware/code.fd" \
        -drive "if=pflash,format=raw,unit=1,file=$run/vars.fd" "$@"
fi
WL_INSTANCE_DISK_BOOT=1 sh tools/instance/boot.sh "$name" "$disk" "$log" \
    -chardev "socket,id=waytpm,path=$run/tpm.sock" -tpmdev emulator,id=waytpm,chardev=waytpm \
    -device tpm-tis,tpmdev=waytpm "$@"
