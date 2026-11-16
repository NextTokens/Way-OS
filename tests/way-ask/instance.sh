#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Stage artifacts as files; installation and service changes happen only in QEMU.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
work="${WAY_ASK_SCRATCH:-$root/local/tmp/way-ask}/instance-$$"
mkdir -p "$work/payload/bin" "$work/payload/lib"
export TMPDIR="$work"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
make -C "$root/services" -f broker/Makefile way-ask EXTRA_CFLAGS=-Werror
cp "$root/tools/instance/payloads/way-ask/"* "$work/payload/"
for name in wayllm-broker way-askd ai; do
    binary="$root/local/build/way-ask/plain/bin/$name"
    cp "$binary" "$work/payload/bin/"
    ldd "$binary" | awk '$2 == "=>" && $3 ~ /^\// {print $3}
                         $1 ~ /^\/.*ld-linux/ {print $1}' |
    while IFS= read -r library; do cp -L "$library" "$work/payload/lib/"; done
done
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$root/tools/kernel-variant.sh" instance)}
export WL_KERNEL_OUT
sh "$root/tools/instance/run-instance.sh" "$work/payload"
