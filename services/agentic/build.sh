#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${WL_AGENTIC_SCRATCH:-$WL/local/tmp/way-agentic}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
mode=${1:-plain}
out=${WL_AGENTIC_OUT:-$WL/local/build/way-agentic/$mode}
mkdir -p "$out/obj" "$out/bin" "$out/include/linux"
exec 9>"$out/build.lock"
flock 9
flags='-O2 -g -std=gnu11 -Wall -Wextra -Werror'
rustflags='-Dwarnings -C opt-level=2'
if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
 flags="$flags -ffile-prefix-map=$HOME=/home/build"
 rustflags="$rustflags --remap-path-prefix=$HOME=/home/build"
fi
flags="$flags -ffile-prefix-map=$WL=/waylinux"
rustflags="$rustflags --remap-path-prefix=$WL=/waylinux"
case $mode in
 plain|san)
 # The host stand-ins: the gate client (wayagent_cli.c, through platform.c) speaks their wire.
 flags="$flags -DWAY_STANDIN_WIRE"
 backend='services/compat/way_rights_stub.c services/compat/way_audit_file.c services/compat/way_ticket_stub.c'
 if [ "$mode" = san ]; then
   flags="$flags -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
   rustflags="$rustflags -l dylib=asan -l dylib=ubsan"
 fi ;;
 kernel)
 src=${WL_KERNEL_SRC:-$WL/linux}
 for h in way.h way_consent.h lsm.h landlock.h; do cp "$src/include/uapi/linux/$h" "$out/include/linux/"; done
 flags="$flags -DWAY_KERNEL -I$out/include"
 rustflags="$rustflags -C target-feature=+crt-static"
 backend='services/compat/way_rights_kernel.c services/compat/way_audit_kernel.c services/compat/way_ticket_kernel.c' ;;
 *) exit 2 ;;
esac
objects=
for f in services/agentic/platform.c services/compat/way_ipc.c services/compat/way_proc.c $backend; do
 obj=$out/obj/$(basename "$f" .c).o
 cc $flags -c "$f" -o "$obj"
 objects="$objects $obj"
done
obj=$out/obj/sha256.o
cc $flags -c services/compat/sha256.c -o "$obj"
objects="$objects $obj"
ar rcs "$out/libagentic.a" $objects
rustc --edition=2021 $rustflags services/agentic/main.rs -L "$out" -l static=agentic -o "$out/bin/way-agentic"
printf '%s\n' "$out/bin/way-agentic"
