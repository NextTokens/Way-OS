#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
# A checkout build uses the selected tool root's compilers (env.sh). The builder guest stages
# this recipe without env.sh and names its own compilers.
way_rustc=rustc
if [ -f "$WL/env.sh" ]; then
    . "$WL/env.sh"
    # The Rust wrapper runs on the tool root's own sh (toolroot_sh, decision 23).
    . "$WL/tools/toolroot-select.sh"
    way_rustc="toolroot_sh $WL/tools/toolroot-bin/rustc"
fi
cd "$WL"
export TMPDIR=${WL_AGENTIC_SCRATCH:-$WL/local/tmp/way-agentic}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
mode=${1:-plain}
[ $# -eq 0 ] || shift
# The compilers are parameters (CC=, AR=, RUSTC=), the build machine's own by default. In kernel
# mode LINK=dynamic links way-agentic and console-drain as their policy rows state (against the C
# library of the system that builds them: the image builder guest, image/guest-build.sh);
# LINK=static, the default, links them statically, for the test guests that carry a build of
# this machine.
CC=cc AR=ar RUSTC=$way_rustc LINK=static
for arg; do
 case $arg in
  CC=?*) CC=${arg#CC=} ;;
  AR=?*) AR=${arg#AR=} ;;
  RUSTC=?*) RUSTC=${arg#RUSTC=} ;;
  LINK=static|LINK=dynamic) LINK=${arg#LINK=} ;;
  *) echo "services/agentic/build.sh: unknown parameter: $arg" >&2; exit 2 ;;
 esac
done
out=${WL_AGENTIC_OUT:-$WL/local/build/way-agentic/$mode}
mkdir -p "$out/obj" "$out/bin" "$out/include/linux"
exec 9>"$out/build.lock"
flock 9
# Compile and link properties: services/compat/buildflags.sh, the one place they are written.
flags="-std=gnu11 -Wall -Wextra -Werror $(sh services/compat/buildflags.sh c-exe "$WL" "$out" /build/agentic)"
rustflags="-Dwarnings $(sh services/compat/buildflags.sh rust "$WL" "$out" /build/agentic)"
ldflags=$(sh services/compat/buildflags.sh ld-static-pie)
[ "$LINK" = static ] || ldflags=$(sh services/compat/buildflags.sh ld-pie)
case $mode in
 plain|san)
 # The host stand-ins: the gate client (wayagent_cli.c, through platform.c) speaks their wire.
 flags="$flags -DWAY_STANDIN_WIRE"
 backend='services/compat/way_rights_stub.c services/compat/way_audit_file.c services/compat/way_ticket_stub.c'
 if [ "$mode" = san ]; then
   flags="$flags -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
   # The sanitizer link as the C compiler makes it: with its default libraries (rustc passes
   # -nodefaultlibs otherwise) and -fsanitize, the driver puts each runtime first and keeps it
   # under --as-needed. Named as -l before the archive, --as-needed dropped them.
   rustflags="$rustflags -C default-linker-libraries=yes -C link-arg=-fsanitize=address,undefined"
 fi ;;
 kernel)
 src=${WL_KERNEL_SRC:-$WL/linux}
 for h in way.h way_consent.h lsm.h landlock.h; do cp "$src/include/uapi/linux/$h" "$out/include/linux/"; done
 flags="$flags -DWAY_KERNEL -I$out/include"
 [ "$LINK" = dynamic ] || rustflags="$rustflags $(sh services/compat/buildflags.sh rust-static)"
 backend='services/compat/way_rights_kernel.c services/compat/way_audit_kernel.c services/compat/way_ticket_kernel.c' ;;
 *) exit 2 ;;
esac
objects=
for f in services/agentic/platform.c services/compat/way_ipc.c services/compat/way_proc.c $backend; do
 obj=$out/obj/$(basename "$f" .c).o
 $CC $flags -c "$f" -o "$obj"
 objects="$objects $obj"
done
obj=$out/obj/sha256.o
$CC $flags -c services/compat/sha256.c -o "$obj"
objects="$objects $obj"
# One archive per mode, its members the fixed list of that mode: an output folder used for
# two modes keeps two archives, never one with the objects of both.
$AR rcs "$out/libagentic-$mode.a" $objects
$RUSTC --edition=2021 $rustflags services/agentic/main.rs -L "$out" -l static=agentic-$mode -o "$out/bin/way-agentic"
if [ "$mode" = kernel ]; then
 # The first-boot console drain of the agentic image (/usr/lib/way-agentic/console-drain).
 $CC $flags $ldflags services/agentic/console-drain.c -o "$out/bin/console-drain"
fi
printf '%s\n' "$out/bin/way-agentic"
