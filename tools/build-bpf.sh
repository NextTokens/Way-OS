#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Compile only. BPF loading and scheduler execution belong exclusively in guests.
# WL_KERNEL_SRC/OUT select the source and its built vmlinux, never host BTF.
# WL_BPF_TEST=1 additionally builds the deliberately broken test scheduler.
set -eu
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR="$WL/local/tmp/way-sched"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
mkdir -p "$TMPDIR"
. "$WL/env.sh"
SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out dev
KOUT=$WL_KERNEL_OUT
OUT=${WL_BPF_OUT:-$WL/local/build/bpf-way-sched}
JOBS=${WL_JOBS:-8}
[ -f "$KOUT/vmlinux" ] || { echo 'build-bpf: build the guest kernel first' >&2; exit 1; }
if [ "${1:-}" != --bounded ]; then
    if systemd-run --user --scope --quiet true 2>/dev/null; then
        exec systemd-run --user --scope --quiet -p MemoryMax=8G -p CPUQuota="$((JOBS * 100))%" \
            nice -n 10 sh "$0" --bounded
    fi
    ulimit -v 8388608
    exec nice -n 10 sh "$0" --bounded
fi
# Who compiles and links what follows the selected tool root (tools/toolroot-select.sh).
# Every cc and gcc of the two kernel-tree makes and of this script is
# tools/toolroot-bin's (the tool root's GCC), ld and ar are the tool root's
# binutils (the kernel tools' Makefiles take LD, AR, HOSTLD, HOSTAR from PATH otherwise:
# libbpf's objects are combined with ld -r), and the loaders are linked DYNAMICALLY against the
# guest runtime (Debian's static libelf leaves eu_search_tree_init/fini undefined), to be
# copied with their libraries by tools/toolroot-closure.sh. libbpf is linked in statically
# from this build's own libbpf.a either way. bpftool's bootstrap runs on this machine only:
# it is the tool root's dynamic link too and finds its libraries through env.sh.
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
LINK_STATIC=
PATH="$WL/tools/toolroot-bin:$PATH"
LD="$WL_TOOLROOT_SELECTED/usr/bin/x86_64-linux-gnu-ld"
AR="$WL_TOOLROOT_SELECTED/usr/bin/x86_64-linux-gnu-ar"
for tool in "$LD" "$AR"; do
    [ -x "$tool" ] || { echo "build-bpf: the selected tool root has no $tool: run sh tools/fetch-toolroot.sh" >&2; exit 1; }
done
HOSTLD=$LD HOSTAR=$AR
export PATH LD AR HOSTLD HOSTAR
# The BPF objects' compiler: the tool root's Clang. It gets the
# tool root as its sysroot (carried in CLANG, so both kernel-tree makes and the Makefile's own
# include probe, `$(CLANG) -v -E -` turned into -idirafter flags, see it), and the include list
# it reports must lie inside the tool root or the kernel trees, or the build stops.
CLANG="$WL_TOOLROOT/usr/bin/clang-$WL_LLVM"
CLANG="$CLANG --sysroot=$WL_TOOLROOT_SELECTED"
_src_p=$(CDPATH= cd -P -- "$SRC" && pwd -P && echo .); _src_p=${_src_p%?}; _src_p=${_src_p%?}
_kout_p=$(CDPATH= cd -P -- "$KOUT" && pwd -P && echo .); _kout_p=${_kout_p%?}; _kout_p=${_kout_p%?}
mkdir -p -- "$OUT"
_out_p=$(CDPATH= cd -P -- "$OUT" && pwd -P && echo .); _out_p=${_out_p%?}; _out_p=${_out_p%?}
$CLANG -v -E - < /dev/null 2>&1 | sed -n '/search starts here:/,/End of search list./{ s|^ \(/.*\)|\1|p }' > "$TMPDIR/clang-includes"
[ -s "$TMPDIR/clang-includes" ] || { echo "build-bpf: $CLANG reported no include folder" >&2; exit 1; }
while IFS= read -r dir; do
    real=$(readlink -m -- "$dir" && echo .) || { echo "build-bpf: refused: cannot resolve $dir" >&2; exit 1; }
    real=${real%?}; real=${real%?}
    ok=0
    for top in "$WL_TOOLROOT_SELECTED" "$_src_p" "$_kout_p" "$_out_p"; do
        case "$real" in "$top"|"$top"/*) ok=1 ;; esac
    done
    [ "$ok" = 1 ] || { echo "build-bpf: refused: Clang's include folder $dir ($real) lies outside the selected tool root and the kernel trees" >&2; exit 1; }
done < "$TMPDIR/clang-includes"
mkdir -p "$OUT/host"
# The bootstrap supports offline BTF dumping and skeleton generation. No probe
# or load command is run here. Its dependencies are all from the kernel tree.
make -s -j"$JOBS" -C "$SRC/tools/bpf/bpftool" OUTPUT="$OUT/host/" \
    SKIP_LLVM=1 SKIP_LIBBFD=1 SKIP_CRYPTO=1 bootstrap
BPFTOOL="$OUT/host/bootstrap/bpftool"
# Force regeneration even if switching to an older kernel build directory.
mkdir -p "$OUT/build/include"
identity=$(stat -c '%n %s %y' "$KOUT/vmlinux")
if [ "$(cat "$OUT/btf-input" 2>/dev/null || true)" != "$identity" ]; then
    if [ -f "$OUT/build/include/vmlinux.h" ]; then unlink "$OUT/build/include/vmlinux.h"; fi
    printf '%s\n' "$identity" > "$OUT/btf-input"
fi
make -s -j"$JOBS" -C "$SRC/tools/sched_ext" O="$OUT" \
    VMLINUX_BTF="$KOUT/vmlinux" BPFTOOL="$BPFTOOL" \
    CLANG="$CLANG" LDFLAGS='-lelf -lz -lzstd -lpthread' "$OUT/build/include/vmlinux.h" scx_simple
gcc $LINK_STATIC -o "$OUT/build/bin/scx_simple" \
    "$OUT/build/obj/sched_ext/scx_simple.o" "$OUT/build/obj/libbpf/libbpf.a" \
    -lelf -lz -lzstd -lpthread
if [ -f "$WL/kernel/bpf/sched/Makefile" ]; then
    # The BPF objects' C library headers: the selected tool root's (tools/toolroot-closure.sh).
    sysinc=$(sh "$WL/tools/toolroot-closure.sh" --include)
    make -s -j"$JOBS" -C "$WL" -f kernel/bpf/sched/Makefile \
        SRC="$SRC" OUT="$OUT" BPFTOOL="$BPFTOOL" MULTIARCH_INCLUDE="$sysinc/$WL_MULTIARCH" \
        CLANG="$CLANG" TEST="${WL_BPF_TEST:-0}" STATIC="$LINK_STATIC"
fi
# The programs built, listed (not the machine's file: a clean Debian machine has none).
ls -l -- "$OUT/build/bin/"
echo "build-bpf: ready: $OUT/build/bin"
