#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the guest payload of tests/way-kshutdown for one case and prints its directory: the
# static guest program (guest/kshutdown.c, against this fork's interface header), test.sh,
# and for the anchor cases the TPM emulator with the libraries it loads (run only inside the
# guest, behind the kernel's virtual TPM proxy, as tests/way-audit does).
#
# Usage: sh tests/way-kshutdown/build.sh <case> <poweroff|reboot>   (cases: README.md)
#   WL_KERNEL_SRC  kernel tree whose include/uapi/linux/way.h is used (default linux/)
#   WL_SWTPM       the TPM emulator (default /usr/bin/swtpm)
#   WL_TEST_OUT    payload directory (default local/tmp/way-kshutdown/payload-<case>)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE=$WL/tests/way-kshutdown
CASE=$1 MODE=$2
case "$CASE" in net|net-toggle|anchor|anchor-flood|anchor-stop|anchor-kill) ;; *) echo "build: unknown case $CASE" >&2; exit 2 ;; esac
case "$MODE" in poweroff|reboot) ;; *) echo "build: unknown mode $MODE" >&2; exit 2 ;; esac
SRC=${WL_KERNEL_SRC:-$WL/linux}
PAYLOAD=${WL_TEST_OUT:-$WL/local/tmp/way-kshutdown/payload-$CASE}
HEADERS=$WL/local/tmp/way-kshutdown/include
export TMPDIR=$WL/local/tmp/way-kshutdown/compiler
rm -rf "${PAYLOAD:?}" "${HEADERS:?}"
mkdir -p "$PAYLOAD" "$HEADERS/linux" "$TMPDIR"
cp "$SRC/include/uapi/linux/way.h" "$HEADERS/linux/"
gcc -static -O2 -Wall -Wextra -Werror -I "$HEADERS" -o "$PAYLOAD/kshutdown" "$HERE/guest/kshutdown.c"
cp "$HERE/test.sh" "$PAYLOAD/"
echo "$CASE" > "$PAYLOAD/case"
echo "$MODE" > "$PAYLOAD/mode"
case "$CASE" in net*) ;; *)
    SWTPM=${WL_SWTPM:-/usr/bin/swtpm}
    [ -x "$SWTPM" ] || { echo "build: no TPM emulator at $SWTPM (set WL_SWTPM)" >&2; exit 1; }
    mkdir -p "$PAYLOAD/swtpm/lib"
    cp "$SWTPM" "$PAYLOAD/swtpm/swtpm"
    ldd "$SWTPM" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }
                        $1 ~ /^\/.*ld-linux/ { print $1 }' |
    while read -r library; do cp -L "$library" "$PAYLOAD/swtpm/lib/"; done
    [ -f "$PAYLOAD/swtpm/lib/ld-linux-x86-64.so.2" ] || { echo "build: no dynamic loader for $SWTPM" >&2; exit 1; }
    ;;
esac
chmod -R a+rX "$PAYLOAD"
chmod 755 "$PAYLOAD/kshutdown" "$PAYLOAD/test.sh"
echo "$PAYLOAD"
