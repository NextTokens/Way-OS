#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The fourth red-team battery. Its kernel is the `coverage` variant (kernel/variants.conf: the dev
# base with tests/way-redteam4/kernel.config), asked through tools/kernel-out.sh as every suite
# asks for its own: built by tools/kernel-variant.sh into an output of its own when absent, never
# a shared variant. A given WL_KERNEL_OUT (tests/way-redteam4/build.sh's private build) is used as
# it is. WL_KERNEL_SRC defaults to linux/, the kernel main, as for every suite.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out coverage
if [ "${1:-all}" = all ]; then
    failed=
    mkdir -p "$WL/local/tmp/way-coverage/runs"
    WL_RT4_RUNS=$(mktemp "$WL/local/tmp/way-coverage/runs/all.XXXXXXXX")
    export WL_RT4_RUNS
    for case in peer routes actor consent-full consent-edges consent-deadlines audit audit-cross decide-replace decide-unload decide-unload-bound decide-fifo; do
        if ! sh "$0" "$case"; then
            failed="${failed:+$failed }$case"
        fi
    done
    # The battery's result line: the one rule over every run's log (a run that never reached
    # its judge has no log in the list, and its cases are NOT RUN there).
    total=0
    # shellcheck disable=SC2046
    python3 tools/redteam-verdict.py --cases tests/way-redteam4/cases.toml --total --all-profiles \
        $(cat "$WL_RT4_RUNS") || total=$?
    if [ -n "$failed" ] || [ "$total" -ne 0 ]; then
        echo "way-redteam4 failed cases: ${failed:-none by its own judge; the rule failed}" >&2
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
cp tests/way-redteam4/* tools/redteam-verdict.py "$TMPDIR/sources/"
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
# The commits of the result line: short, with a mark when the tree has changes not committed.
for tree in outer:. kernel:"$WL_KERNEL_SRC"; do
    printf '%s%s\n' "$(git -C "${tree#*:}" rev-parse --short=9 HEAD)" \
        "$(test -z "$(git -C "${tree#*:}" status --porcelain --untracked-files=no)" || echo -dirty)" \
        > "$TMPDIR/${tree%%:*}-ident"
done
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
# 300 s: the timing cases may retry (decide.c, cross.c, consent.c: up to three tries each).
export WL_VM_CPUS=2 WL_VM_MEMORY=1024 WL_VM_SECONDS=300
if ! nice -n 10 sh tools/run-vm.sh "$name" > "$TMPDIR/run.log" 2>&1; then
    cat "$TMPDIR/run.log"
    exit 1
fi
cat "$TMPDIR/run.log"
WL_RT4_OUTER=$(cat "$TMPDIR/outer-ident") WL_RT4_KERNEL=$(cat "$TMPDIR/kernel-ident") \
    python3 "$TMPDIR/sources/judge.py" "$case" "$TMPDIR/run.log"
# Into the battery's total only once its own judge passed (run.sh all).
[ -z "${WL_RT4_RUNS:-}" ] || printf '%s=%s\n' "$case" "$TMPDIR/run.log" >> "$WL_RT4_RUNS"
