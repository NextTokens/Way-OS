#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run with an existing private kernel; never builds a shared variant implicitly.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
: "${WL_KERNEL_SRC:?set WL_KERNEL_SRC to the read-only kernel tree}"
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-way-coverage}
. "$WL/tools/kernel-out.sh"
kernel_out dev
if [ "${1:-all}" = all ]; then
    failed=
    for case in peer routes actor consent-full consent-edges consent-deadlines audit audit-cross decide-replace decide-unload decide-unload-bound decide-fifo; do
        if ! sh "$0" "$case"; then
            failed="${failed:+$failed }$case"
        fi
    done
    if [ -n "$failed" ]; then
        echo "way-redteam4 failed cases: $failed" >&2
        exit 1
    fi
    exit 0
fi
case=$1
case "$case" in
peer|routes|actor|audit) source=$case ;;
audit-cross) source=cross ;;
consent-full|consent-edges|consent-deadlines) source=consent ;;
decide-replace|decide-unload|decide-unload-bound|decide-fifo) source=decide ;;
*) echo 'unknown case' >&2; exit 2 ;;
esac
used=$(df -P "$WL" | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
[ "$used" -le 85 ] || { echo 'disk above 85%, stopping' >&2; exit 85; }
df -h "$WL"
mkdir -p "$WL/local/tmp/way-coverage/runs"
export TMPDIR=$(mktemp -d "$WL/local/tmp/way-coverage/runs/$case.XXXXXXXX")
echo "way-redteam4 run: $TMPDIR"
mkdir "$TMPDIR/include" "$TMPDIR/include/linux" "$TMPDIR/payload" "$TMPDIR/sources"
cp tests/way-redteam4/* "$TMPDIR/sources/"
for header in way.h lsm.h way_consent.h way_engine.h way_decide.h; do
    cp "$WL_KERNEL_SRC/include/uapi/linux/$header" "$TMPDIR/include/linux/"
done
# Hash all unit sources, selected UAPI and the project runner inputs before
# compilation. Preserve this manifest beside run.log even after payload cleanup.
sha256sum "$TMPDIR"/sources/* "$TMPDIR"/include/linux/* \
    tools/run-vm.sh tools/mk-initramfs.sh tools/kernel-out.sh tools/guest/init tools/guest/handover.c \
    tools/judge-boot.sh tools/judge-log.sh > "$TMPDIR/sources.sha256"
git rev-parse HEAD > "$TMPDIR/outer-commit"
git -C "$WL_KERNEL_SRC" rev-parse HEAD > "$TMPDIR/kernel-commit"
sha256sum "$WL_KERNEL_OUT/.config" "$WL_KERNEL_OUT/arch/x86/boot/bzImage" \
    > "$TMPDIR/kernel.sha256"
gcc -static -O2 -Wall -Wextra -Werror -pthread -I "$TMPDIR/include" \
    -o "$TMPDIR/payload/$source" "$TMPDIR/sources/$source.c"
if [ "$source" = decide ] || [ "$source" = cross ]; then
    python3 "$TMPDIR/sources/models.py" "$TMPDIR/payload"
    cp "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko" \
       "$WL_KERNEL_OUT/drivers/way/decide/way_decide.ko" "$TMPDIR/payload/"
fi
sha256sum "$TMPDIR"/payload/* > "$TMPDIR/payload.sha256"
cp "$TMPDIR/sources/test.sh" "$TMPDIR/payload/test.sh"
printf '%s\n' "$case" > "$TMPDIR/payload/case"
name=way-redteam4-$case-$(date +%Y%m%d-%H%M%S)-$$
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/payload" sh tools/mk-initramfs.sh "$name"
export WL_VM_CPUS=2 WL_VM_MEMORY=1024 WL_VM_SECONDS=180
if ! nice -n 10 sh tools/run-vm.sh "$name" > "$TMPDIR/run.log" 2>&1; then
    cat "$TMPDIR/run.log"
    exit 1
fi
cat "$TMPDIR/run.log"
python3 "$TMPDIR/sources/judge.py" "$case" "$TMPDIR/run.log"
