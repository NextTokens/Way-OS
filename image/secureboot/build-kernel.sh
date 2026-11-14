#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=$WL/local/tmp/way-secureboot
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/.worktrees/way-secureboot}
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-way-secureboot}
export WL_JOBS=8
[ -f "$TMPDIR/signing.config" ] || sh image/secureboot/prepare.sh
export WL_KERNEL_FRAGMENTS="$WL/kernel/configs/instance.config $WL/image/secureboot/kernel.config $TMPDIR/signing.config"
sh tools/build-kernel.sh dev
# The instance packer copies build outputs, rather than modules_install output.
# Sign every module in that source set, including those omitted from the image.
while read -r obj; do
    ko=$WL_KERNEL_OUT/${obj%.o}.ko
    if [ "$(modinfo -F signer "$ko")" != 'Way ephemeral project' ]; then
        "$WL_KERNEL_OUT/scripts/sign-file" sha256 "$TMPDIR/keys/project.key" "$TMPDIR/keys/project.crt" "$ko"
    fi
    [ "$(modinfo -F signer "$ko")" = 'Way ephemeral project' ]
done < "$WL_KERNEL_OUT/modules.order"
rm -f "$WL/local/build/instance/modules-$(basename "$WL_KERNEL_OUT").img"
echo 'way-secureboot: kernel and all module signatures ready'
