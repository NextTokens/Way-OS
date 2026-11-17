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
    for case in peer routes actor consent-full consent-edges audit decide-replace decide-unload decide-fifo; do
        sh "$0" "$case"
    done
    exit
fi
case=$1
case "$case" in
peer|routes|actor|audit) source=$case ;;
consent-full|consent-edges) source=consent ;;
decide-replace|decide-unload|decide-fifo) source=decide ;;
*) echo 'unknown case' >&2; exit 2 ;;
esac
used=$(df -P . | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
[ "$used" -le 85 ] || { echo 'disk above 85%, stopping' >&2; exit 85; }
df -h .
mkdir -p "$WL/local/tmp/way-coverage/runs"
export TMPDIR=$(mktemp -d "$WL/local/tmp/way-coverage/runs/$case.XXXXXXXX")
echo "way-redteam4 run: $TMPDIR"
mkdir "$TMPDIR/include" "$TMPDIR/include/linux" "$TMPDIR/payload"
for header in way.h lsm.h way_consent.h way_engine.h way_decide.h; do
    cp "$WL_KERNEL_SRC/include/uapi/linux/$header" "$TMPDIR/include/linux/"
done
gcc -static -O2 -Wall -Wextra -Werror -pthread -I "$TMPDIR/include" \
    -o "$TMPDIR/payload/$source" "$WL/tests/way-redteam4/$source.c"
if [ "$source" = decide ]; then
    python3 "$WL/tests/way-redteam4/models.py" "$TMPDIR/payload"
    cp "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko" \
       "$WL_KERNEL_OUT/drivers/way/decide/way_decide.ko" "$TMPDIR/payload/"
fi
cp "$WL/tests/way-redteam4/test.sh" "$TMPDIR/payload/test.sh"
printf '%s\n' "$case" > "$TMPDIR/payload/case"
name=way-redteam4-$case-$(date +%Y%m%d-%H%M%S)-$$
WL_GUEST_MODULES=none WL_GUEST_PAYLOAD="$TMPDIR/payload" sh tools/mk-initramfs.sh "$name"
export WL_VM_CPUS=2 WL_VM_MEMORY=1024 WL_VM_SECONDS=180
if ! nice -n 10 sh tools/run-vm.sh "$name" > "$TMPDIR/run.log" 2>&1; then
    cat "$TMPDIR/run.log"
    exit 1
fi
cat "$TMPDIR/run.log"
python3 tests/way-redteam4/judge.py "$case" "$TMPDIR/run.log"
