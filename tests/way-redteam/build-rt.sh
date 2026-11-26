#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the second attack battery (the rt program: guest/rt_*.c). The first
# battery is guest/redteam.c with its own build.sh; this one keeps a private
# scratch and payload name so the two never overwrite each other's files.
#
# Usage: sh tests/way-redteam/build-rt.sh
#   WL_KERNEL_SRC   kernel tree with the Way headers (default linux/)
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE="$WL/tests/way-redteam"
SRC="${WL_KERNEL_SRC:-$WL/linux}"
SCRATCH="${WL_RT_RT_SCRATCH:-$WL/local/tmp/way-redteam-rt}"
PAYLOAD="$SCRATCH/payload"
HEADERS="$SCRATCH/include"

fail() { echo "build-rt: $*" >&2; exit 1; }
[ -f "$SRC/include/uapi/linux/way.h" ] ||
	fail "no include/uapi/linux/way.h in $SRC (set WL_KERNEL_SRC)"

mkdir -p "$PAYLOAD" "$HEADERS/linux"
rm -f "$PAYLOAD/rt"
# A header the kernel tree lacks comes from the selected tool root's (tools/toolroot-closure.sh).
SYSINC=$(sh "$WL/tools/toolroot-closure.sh" --include)
for h in way.h lsm.h pidfd.h fcntl.h way_consent.h way_engine.h \
	 way_decide.h way_store.h; do
	if [ -f "$SRC/include/uapi/linux/$h" ]; then
		cp "$SRC/include/uapi/linux/$h" "$HEADERS/linux/"
	elif [ -f "$SYSINC/linux/$h" ]; then
		sh "$WL/tools/toolroot-closure.sh" --inside "$SYSINC/linux/$h" || exit 1
		cp "$SYSINC/linux/$h" "$HEADERS/linux/"
	fi
done
[ -f "$HEADERS/linux/way.h" ] || fail "no way.h anywhere"

CFLAGS="-static -O2 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-parameter -pthread"
# shellcheck disable=SC2086
gcc $CFLAGS -I "$HEADERS" -o "$PAYLOAD/rt" "$HERE"/guest/rt_main.c \
	"$HERE"/guest/rt_state.c \
	"$HERE"/guest/rt_lsm.c "$HERE"/guest/rt_consent.c "$HERE"/guest/rt_audit.c \
	"$HERE"/guest/rt_engine.c "$HERE"/guest/rt_decide.c \
	"$HERE"/guest/rt_store.c "$HERE"/guest/rt_fuzz.c
chmod 755 "$PAYLOAD/rt"
echo "$PAYLOAD"
