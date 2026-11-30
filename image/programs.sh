#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The recipes of the image's own programs (image/programs.policy): way-firstboot, way-ai-setup,
# way-ai-setup-client and way-audit-verify, into OUT/bin.
#
#   sh image/programs.sh OUT=dir [KERNEL_SRC=dir] [CC=cc] [AR=ar] [RUSTC=rustc] [LINK=static|dynamic]
#
# KERNEL_SRC is the kernel tree whose interface headers are copied in (default: WL_KERNEL_SRC,
# then linux/). The compile and link properties come from services/compat/buildflags.sh alone.
# LINK=dynamic links the four as their policy rows state (against the C library of the system
# that builds them: the image builder guest, image/guest-build.sh); LINK=static, the default,
# links them statically, for the test guests that carry a build of this machine.
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
# A checkout build uses the selected tool root's compilers (env.sh). The builder guest stages
# this recipe without env.sh and names its own compilers.
way_rustc=rustc
if [ -f "$WL/env.sh" ]; then
    . "$WL/env.sh"
    # The Rust wrapper runs on the tool root's own sh (toolroot_sh, decision 23).
    . "$WL/tools/toolroot-select.sh"
    way_rustc="toolroot_sh $WL/tools/toolroot-bin/rustc"
fi
OUT=
SRC=${WL_KERNEL_SRC:-$WL/linux}
CC=cc AR=ar RUSTC=$way_rustc LINK=static
for arg; do
    case $arg in
        OUT=/?*) OUT=${arg#OUT=} ;;
        KERNEL_SRC=/?*) SRC=${arg#KERNEL_SRC=} ;;
        CC=?*) CC=${arg#CC=} ;;
        AR=?*) AR=${arg#AR=} ;;
        RUSTC=?*) RUSTC=${arg#RUSTC=} ;;
        LINK=static|LINK=dynamic) LINK=${arg#LINK=} ;;
        *) echo "image/programs.sh: unknown parameter: $arg" >&2; exit 2 ;;
    esac
done
[ -n "$OUT" ] || { echo 'image/programs.sh: OUT=<absolute folder> is required' >&2; exit 2; }
mkdir -p "$OUT/obj" "$OUT/bin" "$OUT/include/linux"
flags=$WL/services/compat/buildflags.sh
cflags="-Wall -Wextra -Werror $(sh "$flags" c-exe "$WL" "$OUT" /build/image)"
rustflags="-D warnings $(sh "$flags" rust "$WL" "$OUT" /build/image)"
rust_static=$(sh "$flags" rust-static)
ld_static=$(sh "$flags" ld-static-pie)
if [ "$LINK" = dynamic ]; then
    rust_static=
    ld_static=$(sh "$flags" ld-pie)
fi
for h in way way_consent lsm landlock; do cp "$SRC/include/uapi/linux/$h.h" "$OUT/include/linux/"; done
$RUSTC --edition=2024 $rustflags $rust_static "$WL/image/firstboot.rs" -o "$OUT/bin/way-firstboot"
$CC -std=gnu11 $cflags -I "$OUT/include" -c "$WL/services/compat/way_audit_kernel.c" -o "$OUT/obj/ai_setup_audit.o"
$CC -std=gnu11 $cflags -I "$OUT/include" -c "$WL/image/ai_setup_peer.c" -o "$OUT/obj/ai_setup_peer.o"
# The C objects as an archive: rustc places a native library before the C library, which a
# static link needs (an object given as a link argument comes after it with some versions).
rm -f "$OUT/obj/libaisetup.a"
$AR rcs "$OUT/obj/libaisetup.a" "$OUT/obj/ai_setup_audit.o" "$OUT/obj/ai_setup_peer.o"
$RUSTC --edition=2024 $rustflags $rust_static -L "$OUT/obj" -l static=aisetup \
    "$WL/image/ai_setup.rs" -o "$OUT/bin/way-ai-setup"
$CC -std=gnu11 $cflags $ld_static "$WL/image/ai_setup_client.c" -o "$OUT/bin/way-ai-setup-client"
$CC -D_GNU_SOURCE $cflags $ld_static -I "$OUT/include" \
    -o "$OUT/bin/way-audit-verify" "$WL"/tests/way-audit/verify/*.c
echo 'image programs build: PASS'
