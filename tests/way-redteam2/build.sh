#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the second red-team battery (the rt2 program of guest/*.c). Private
# scratch and payload name, so this unit never overwrites another unit's
# files.
#
# Usage: sh tests/way-redteam2/build.sh
#   WL_KERNEL_SRC   kernel tree with the Way headers (default linux/)
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$WL/tests/way-redteam2"
SRC="${WL_KERNEL_SRC:-$WL/linux}"
SCRATCH="${WL_RT2_SCRATCH:-$WL/local/tmp/way-redteam2}"
PAYLOAD="$SCRATCH/payload"
HEADERS="$SCRATCH/include"

fail() { echo "build-rt2: $*" >&2; exit 1; }
[ -f "$SRC/include/uapi/linux/way.h" ] ||
	fail "no include/uapi/linux/way.h in $SRC (set WL_KERNEL_SRC)"

mkdir -p "$PAYLOAD" "$HEADERS/linux"
rm -f "$PAYLOAD/rt2"
for h in way.h way_consent.h lsm.h io_uring.h bpf.h fanotify.h kexec.h \
	 audit.h syslog.h; do
	if [ -f "$SRC/include/uapi/linux/$h" ]; then
		cp "$SRC/include/uapi/linux/$h" "$HEADERS/linux/"
	elif [ -f "/usr/include/linux/$h" ]; then
		cp "/usr/include/linux/$h" "$HEADERS/linux/"
	fi
done
# io_uring.h pulls in its subheader and linux/fs.h; the host's linux/fs.h
# and linux/types.h serve the rest.
if [ -d "$SRC/include/uapi/linux/io_uring" ]; then
	mkdir -p "$HEADERS/linux/io_uring"
	cp "$SRC"/include/uapi/linux/io_uring/*.h "$HEADERS/linux/io_uring/"
fi
for h in fs.h time_types.h; do
	[ -f "$SRC/include/uapi/linux/$h" ] && cp "$SRC/include/uapi/linux/$h" "$HEADERS/linux/"
done
[ -f "$HEADERS/linux/way.h" ] || fail "no way.h anywhere"
[ -f "$HEADERS/linux/io_uring.h" ] || fail "no io_uring.h anywhere"

CFLAGS="-static -O2 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-parameter"
# shellcheck disable=SC2086
gcc $CFLAGS -I "$HEADERS" -o "$PAYLOAD/rt2" "$HERE"/guest/rt2_main.c \
	"$HERE"/guest/rt2_pool.c "$HERE"/guest/rt2_consent.c \
	"$HERE"/guest/rt2_handoff.c \
	"$HERE"/guest/rt2_routes.c "$HERE"/guest/rt2_regress.c
chmod 755 "$PAYLOAD/rt2"
echo "$PAYLOAD"
