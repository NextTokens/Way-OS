#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
XDG_RUNTIME_DIR=/run/user/"$(id -u)"
export XDG_RUNTIME_DIR
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
export WL_SECUREBOOT_SCRATCH="${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-releasekeys/build}"
export WL_SECUREBOOT_OUT="$WL/local/build/way-releasekeys"
export WL_KERNEL_OUT="$WL/local/build/kernel-way-releasekeys"
export TMPDIR="$WL_SECUREBOOT_SCRATCH"
export PYTHONPATH="$WL_SECUREBOOT_SCRATCH/tools/usr/lib/python3/dist-packages"
df -h .
[ "$(df -P . | awk 'NR == 2 {gsub(/%/, "", $5); print $5}')" -le 85 ] || exit 1
retire_keys() {
    for key in "$WL_SECUREBOOT_SCRATCH/release/"*.key \
        "$WL_SECUREBOOT_SCRATCH/release/module.pem" \
        "$WL_SECUREBOOT_SCRATCH/keys/"*.key \
        "$WL_SECUREBOOT_SCRATCH/keys/module.pem"; do
        [ ! -f "$key" ] || rm -f "$key"
    done
}
trap retire_keys EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
python3 tests/way-release/run.py
